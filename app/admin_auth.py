"""Verwaltung, Teil 1: Anmelden, 2-Wege-Anmeldung, Passwort, Sitzungen.

Die Verwaltung laeuft auf einem eigenen Port, der nur im Heimnetz/VPN
erreichbar ist. Trotzdem: eigener Login, optional TOTP, CSRF-Schutz,
Sperre gegen Raten und Host-Waechter gegen DNS-Rebinding.
"""
import hmac
import ipaddress
import json
import logging
import threading
import time

from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from . import config, db, security, totp, web

COOKIE = "sf_admin"
PENDING_COOKIE = "sf_admin_2fa"   # nach richtigem Passwort, vor dem App-Code
PENDING_MAX_AGE = 300

# Erlaubte Meldungen (?msg=...) - alles andere wird ignoriert.
MSG_KEYS = {
    "links.srv_err_path", "links.srv_err_zip", "links.srv_too_big", "links.srv_empty",
    "adm.done", "adm.err_name", "adm.err_exists", "adm.err_file", "adm.err_too_big", "adm.pw_mismatch",
    "adm.pw_min", "adm.err_current", "adm.bad_request", "adm.saved",
    "pair.ok", "pair.err_code", "pair.err_send", "pair.err_folder", "pair.err_url", "pair.err_devices",
    "links.ok", "links.err_file", "links.err_count", "folders.err_quota", "links.err_pw", "links.pw_changed",
    "tfa.err_code", "tfa.enabled", "tfa.disabled",
}


class AdminHostGuard(BaseHTTPMiddleware):
    """Verwaltung nur
    - ueber eine IP-Adresse (oder localhost/ADMIN_HOSTS) - Schutz gegen DNS-Rebinding,
    - von Absendern aus dem Heimnetz/VPN (private Adressen) - selbst wenn der Port
      versehentlich ins Internet geht, kommt von dort niemand an die Anmeldung.
    Ausserdem: angemeldet bleiben - die Sitzung wird hoechstens taeglich verlaengert."""

    async def dispatch(self, request, call_next):
        host = (request.headers.get("host") or "").strip().lower()
        if host.startswith("["):
            name = host[1:host.find("]")] if "]" in host else host
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        if not host_allowed(name):
            return Response("Forbidden", status_code=403, media_type="text/plain")
        peer = request.client.host if request.client else ""
        if not config.ADMIN_ALLOW_PUBLIC and not peer_is_local(peer):
            return Response("Forbidden", status_code=403, media_type="text/plain")
        response = await call_next(request)
        _renew_session(request, response)
        return response


def peer_is_local(peer: str) -> bool:
    """Privat (Heimnetz, VPN), Loopback oder Link-Local - bzw. nur ADMIN_NETS,
    wenn gesetzt. Bewusst die direkte Gegenstelle - X-Forwarded-For zaehlt hier nicht."""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return True
    if config.ADMIN_NETS:
        return any(ip in net for net in config.ADMIN_NETS)
    return ip.is_private or ip.is_link_local


# --- Einrichtungscode -------------------------------------------------------
# Solange es kein Verwalter-Konto gibt, darf es nur anlegen, wer den Code aus
# dem Container-Log kennt - nicht einfach jedes Geraet im Heimnetz.

_setup_code: str | None = None
_setup_lock = threading.Lock()


def setup_code() -> str:
    global _setup_code
    with _setup_lock:
        if _setup_code is None:
            _setup_code = security.generate_password()
        return _setup_code


def announce_setup_code() -> None:
    """Beim Start ins Log schreiben, falls noch kein Verwalter existiert."""
    if not db.get_admin():
        logging.getLogger("selffile").warning(
            "Noch kein Verwalter-Konto. Einrichtungscode fuer die Verwaltung: %s", setup_code())


def setup_code_ok(sent: str) -> bool:
    given = "".join(sent.split()).lower()
    return bool(given) and hmac.compare_digest(given.encode(), setup_code().encode())


def clear_setup_code() -> None:
    global _setup_code
    with _setup_lock:
        _setup_code = None


def _renew_session(request, response) -> None:
    token = request.cookies.get(COOKIE)
    if not token or "set-cookie" in response.headers:
        return
    exp = security.session_expiry(token)
    if exp is None or exp - time.time() > security.ADMIN_SESSION_MAX_AGE - security.ADMIN_SESSION_RENEW:
        return
    adm = admin_session(request)
    if adm:
        set_admin_cookie(response, request, adm)


def host_allowed(name: str) -> bool:
    if name in ("localhost", "testserver") or name in config.ADMIN_HOSTS:
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def session_key(adm) -> str:
    # Passwortwechsel UND Abmelden (epoch) machen alle alten Sitzungen ungueltig.
    return f'{adm["pw_hash"]}:{adm["epoch"]}'


def admin_session(request: Request):
    adm = db.get_admin()
    if not adm:
        return None
    sess = security.read_session(request.cookies.get(COOKIE), "admin")
    if sess and security.session_matches(sess[1], session_key(adm)):
        return adm
    return None


# Kontoweiter Zaehler fuer den 2. Schritt, unabhaengig von der Absenderadresse.
TFA_LIMIT = 5
TFA_WINDOW = 15 * 60
_tfa_fails: list[float] = []


def tfa_attempt() -> bool:
    now = time.time()
    _tfa_fails[:] = [t for t in _tfa_fails if t > now - TFA_WINDOW]
    if len(_tfa_fails) >= TFA_LIMIT:
        return False
    _tfa_fails.append(now)
    return True


def tfa_refund() -> None:
    if _tfa_fails:
        _tfa_fails.pop()


def check_second_factor(code: str) -> bool:
    """App-Code oder Notfall-Code pruefen und sofort verbrauchen (ohne await:
    im Event-Loop ununterbrochen, kein Doppelverbrauch)."""
    adm = db.get_admin()
    if not adm or not adm["totp_secret"]:
        return False
    counter = totp.verify(adm["totp_secret"], code, adm["totp_last"])
    if counter is not None:
        return db.set_admin_totp_last(counter)
    hashes = json.loads(adm["recovery"] or "[]")
    h = totp.hash_recovery(code)
    if h in hashes:
        hashes.remove(h)
        db.set_admin_recovery(json.dumps(hashes))
        return True
    return False


def back(path: str, msg: str | None = None) -> RedirectResponse:
    if msg:
        path += ("&" if "?" in path else "?") + "msg=" + msg
    return RedirectResponse(path, status_code=303)


async def read_form(request: Request, back_to: str = "/", max_files: int | None = None):
    """Formular lesen + CSRF pruefen. Liefert (form, None) oder (None, Antwort)."""
    form = await request.form(max_files=max_files or links_max_files(), max_fields=400)
    if not security.csrf_ok(request.cookies.get(COOKIE), form.get("csrf")):
        return None, back(back_to, "adm.bad_request")
    return form, None


def links_max_files() -> int:
    from . import links
    return links.MAX_FILES + 5


def ctx(request: Request, active: str | None = None) -> dict:
    msg = request.query_params.get("msg")
    adm = db.get_admin()
    return {
        "csrf": security.csrf_token(request.cookies.get(COOKIE, "")),
        "msg": msg if msg in MSG_KEYS else None,
        "public_url": config.PUBLIC_URL,
        "admin": True,
        "admin_name": adm["username"] if adm else "",
        "tfa_on": bool(adm and adm["totp_secret"]),
        "active": active,
    }


def secure_cookie(request: Request) -> bool:
    peer = request.client.host if request.client else None
    return request.url.scheme == "https" or (
        security.from_trusted_proxy(peer)
        and request.headers.get("x-forwarded-proto", "").lower() == "https")


def set_admin_cookie(resp, request: Request, adm) -> None:
    resp.set_cookie(COOKIE, security.make_session("admin", 1, session_key(adm), security.ADMIN_SESSION_MAX_AGE),
                    max_age=security.ADMIN_SESSION_MAX_AGE, httponly=True, samesite="strict",
                    secure=secure_cookie(request), path="/")
    resp.delete_cookie(PENDING_COOKIE, path="/")


def register(app, dashboard) -> None:
    """Anmelde-/Sicherheitsrouten. `dashboard(request)` zeichnet die Startseite."""

    def _locked(request):
        return web.render(request, "login.html", {"error": "login.locked", "admin": True}, status=429)

    @app.get("/")
    def index(request):
        if not db.get_admin():
            return web.render(request, "admin_setup.html", {"error": None})
        if not admin_session(request):
            return web.render(request, "login.html", {"error": None, "admin": True})
        return dashboard(request)

    @app.post("/_setup")
    async def setup(request):
        if db.get_admin():
            return back("/")
        form = await request.form()
        ip = web.ip_of(request)
        if not security.try_attempt(ip):
            return web.render(request, "admin_setup.html", {"error": "login.locked"}, status=429)
        if not setup_code_ok(str(form.get("code", ""))):
            return web.render(request, "admin_setup.html", {"error": "adm.setup_code_wrong"}, status=403)
        security.refund(ip)
        username = str(form.get("username", "")).strip()
        pw, pw2 = str(form.get("password", "")), str(form.get("password2", ""))
        error = None
        if not db.USER_RE.match(username):
            error = "adm.err_name"
        elif len(pw) < security.MIN_PASSWORD_LEN:
            error = "adm.pw_min"
        elif pw != pw2:
            error = "adm.pw_mismatch"
        if error:
            return web.render(request, "admin_setup.html", {"error": error}, status=400)
        pw_hash = await run_in_threadpool(security.hash_password_limited, pw)
        if not db.create_admin(username, pw_hash):
            return back("/")
        clear_setup_code()
        resp = back("/")
        set_admin_cookie(resp, request, db.get_admin())
        return resp

    @app.post("/_login")
    async def login(request):
        ip = web.ip_of(request)
        form = await request.form()
        if not security.try_attempt(ip):
            return _locked(request)
        adm = db.get_admin()
        username = str(form.get("username", "")).strip()
        pw = str(form.get("password", ""))
        ok = await run_in_threadpool(lambda: bool(adm) and security.verify_password_limited(pw, adm["pw_hash"]))
        if ok and username == adm["username"]:
            security.refund(ip)
            if adm["totp_secret"]:
                resp = web.render(request, "admin_2fa_login.html", {"error": None, "admin": True})
                resp.set_cookie(PENDING_COOKIE,
                                security.make_session("admin2fa", 1, session_key(adm), PENDING_MAX_AGE),
                                max_age=PENDING_MAX_AGE, httponly=True, samesite="strict",
                                secure=secure_cookie(request), path="/")
                return resp
            resp = back("/")
            set_admin_cookie(resp, request, adm)
            return resp
        db.log_event("admin_login_failed")
        return web.render(request, "login.html", {"error": "login.error", "admin": True}, status=403)

    @app.post("/_login2")
    async def login_second(request):
        ip = web.ip_of(request)
        form = await request.form()
        adm = db.get_admin()
        sess = security.read_session(request.cookies.get(PENDING_COOKIE), "admin2fa")
        if not adm or not adm["totp_secret"] or not sess or not security.session_matches(sess[1], session_key(adm)):
            return back("/")
        if not security.try_attempt(ip) or not tfa_attempt():
            return _locked(request)
        if check_second_factor(str(form.get("code", ""))):
            security.refund(ip)
            tfa_refund()
            db.bump_admin_epoch()
            resp = back("/")
            set_admin_cookie(resp, request, db.get_admin())
            return resp
        db.log_event("admin_login_failed")
        return web.render(request, "admin_2fa_login.html", {"error": "tfa.err_code", "admin": True}, status=403)

    @app.post("/_logout")
    async def logout(request):
        if admin_session(request):
            form, err = await read_form(request)
            if not err:
                db.bump_admin_epoch()
        resp = back("/")
        resp.delete_cookie(COOKIE, path="/")
        resp.delete_cookie(PENDING_COOKIE, path="/")
        return resp

    @app.get("/_lang")
    def set_lang(request):
        return web.lang_redirect(request)

    # --- 2-Wege-Anmeldung ---------------------------------------------------

    @app.get("/_2fa")
    def tfa_page(request):
        adm = admin_session(request)
        if not adm:
            return back("/")
        c = ctx(request, "settings")
        c["enabled"] = bool(adm["totp_secret"])
        c["recovery_left"] = len(json.loads(adm["recovery"] or "[]"))
        if not adm["totp_secret"]:
            secret = adm["totp_pending"] or totp.new_secret()
            if not adm["totp_pending"]:
                db.set_admin_totp_pending(secret)
            c["secret"] = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
            c["qr"] = totp.qr_svg_data_uri(totp.provisioning_uri(secret, adm["username"]))
        return web.render(request, "admin_2fa.html", c)

    @app.post("/_2fa/enable")
    async def tfa_enable(request):
        if not admin_session(request):
            return back("/")
        form, err = await read_form(request, "/_2fa")
        if err:
            return err
        adm = db.get_admin()
        if adm["totp_secret"] or not adm["totp_pending"]:
            return back("/_2fa")
        counter = totp.verify(adm["totp_pending"], str(form.get("code", "")), 0)
        if counter is None:
            return back("/_2fa", "tfa.err_code")
        codes = totp.new_recovery_codes()
        db.set_admin_totp(adm["totp_pending"], json.dumps([totp.hash_recovery(c) for c in codes]), counter)
        db.bump_admin_epoch()
        db.log_event("tfa_on")
        c = ctx(request, "settings")
        c.update({"enabled": True, "recovery_codes": codes, "recovery_left": len(codes), "msg": "tfa.enabled",
                  "tfa_on": True})
        resp = web.render(request, "admin_2fa.html", c)
        set_admin_cookie(resp, request, db.get_admin())
        return resp

    @app.post("/_2fa/disable")
    async def tfa_disable(request):
        if not admin_session(request):
            return back("/")
        form, err = await read_form(request, "/_2fa")
        if err:
            return err
        ip = web.ip_of(request)
        if not security.try_attempt(ip) or not tfa_attempt():
            return back("/_2fa", "tfa.err_code")
        adm = db.get_admin()
        pw_ok = await run_in_threadpool(security.verify_password_limited, str(form.get("password", "")),
                                        adm["pw_hash"])
        if not pw_ok or not check_second_factor(str(form.get("code", ""))):
            return back("/_2fa", "tfa.err_code")
        security.refund(ip)
        tfa_refund()
        db.set_admin_totp(None, "[]", 0)
        db.bump_admin_epoch()
        db.log_event("tfa_off")
        resp = back("/_2fa", "tfa.disabled")
        set_admin_cookie(resp, request, db.get_admin())
        return resp

    # --- Verwalter-Passwort -------------------------------------------------

    @app.get("/_password")
    def password_page(request):
        if not admin_session(request):
            return back("/")
        return web.render(request, "admin_password.html", ctx(request, "settings"))

    @app.post("/_password")
    async def change_password(request):
        if not admin_session(request):
            return back("/")
        form, err = await read_form(request, "/_password")
        if err:
            return err
        ip = web.ip_of(request)
        if not security.try_attempt(ip):
            return back("/_password", "adm.err_current")
        adm = db.get_admin()
        cur, pw, pw2 = (str(form.get(k, "")) for k in ("current", "password", "password2"))
        if not await run_in_threadpool(security.verify_password_limited, cur, adm["pw_hash"]):
            return back("/_password", "adm.err_current")
        security.refund(ip)
        if len(pw) < security.MIN_PASSWORD_LEN:
            return back("/_password", "adm.pw_min")
        if pw != pw2:
            return back("/_password", "adm.pw_mismatch")
        pw_hash = await run_in_threadpool(security.hash_password_limited, pw)
        db.set_admin(adm["username"], pw_hash)
        db.log_event("admin_password")
        resp = back("/_password", "adm.done")
        set_admin_cookie(resp, request, db.get_admin())
        return resp

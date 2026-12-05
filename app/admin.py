"""Verwaltung: Ordner, Dateien hochladen/loeschen, Freunde (Logins) verwalten.

Laeuft auf einem eigenen Port, der nur im Heimnetz erreichbar ist und NIE
ueber den Reverse-Proxy freigegeben wird. Trotzdem mit eigenem Login,
CSRF-Schutz und Sperre gegen Passwort-Raten.
"""
import ipaddress
import json
import os
import time
import shutil
import sqlite3
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from . import config, db, i18n, links, pairing, security, totp, web

COOKIE = "sf_admin"
PENDING_COOKIE = "sf_admin_2fa"   # nach richtigem Passwort, vor dem App-Code
PENDING_MAX_AGE = 300
MAX_DEVICES = 5  # pro Freund; begrenzt auch den PBKDF2-Aufwand je Rateversuch
_MSG_KEYS = {"links.err_file", "links.ok", "pair.err_devices", "pair.ok", "pair.err_code", "pair.err_send", "pair.err_folder", "pair.err_url", "adm.done", "adm.err_name", "adm.err_exists", "adm.err_file", "adm.err_too_big",
             "adm.pw_mismatch", "adm.pw_min", "adm.err_current", "adm.bad_request",
             "tfa.err_code", "tfa.enabled", "tfa.disabled"}


class AdminHostGuard(BaseHTTPMiddleware):
    """Verwaltung nur ueber eine IP-Adresse (oder localhost/ADMIN_HOSTS)
    aufrufbar. Schuetzt gegen DNS-Rebinding: eine fremde Webseite kann den
    Browser sonst ueber einen eigenen Namen an diesen Port schicken."""

    async def dispatch(self, request, call_next):
        host = (request.headers.get("host") or "").strip().lower()
        if host.startswith("["):
            name = host[1:host.find("]")] if "]" in host else host
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        if not _host_allowed(name):
            return Response("Forbidden", status_code=403, media_type="text/plain")
        return await call_next(request)


def _host_allowed(name: str) -> bool:
    if name in ("localhost", "testserver") or name in config.ADMIN_HOSTS:
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def _session_key(adm) -> str:
    # Passwortwechsel UND Abmelden (epoch) machen alle alten Sitzungen ungueltig.
    return f'{adm["pw_hash"]}:{adm["epoch"]}'


def _admin_session(request: Request):
    adm = db.get_admin()
    if not adm:
        return None
    sess = security.read_session(request.cookies.get(COOKIE), "admin")
    if sess and security.session_matches(sess[1], _session_key(adm)):
        return adm
    return None


# Kontoweiter Zaehler fuer den 2. Schritt, unabhaengig von der Absender-
# adresse: wer das Passwort kennt, soll den 6-stelligen Code auch mit vielen
# Adressen (Botnetz, IPv6-Netz) nicht durchprobieren koennen.
TFA_LIMIT = 5
TFA_WINDOW = 15 * 60
_tfa_fails: list[float] = []


def _tfa_attempt() -> bool:
    now = time.time()
    _tfa_fails[:] = [t for t in _tfa_fails if t > now - TFA_WINDOW]
    if len(_tfa_fails) >= TFA_LIMIT:
        return False
    _tfa_fails.append(now)
    return True


def _tfa_refund() -> None:
    if _tfa_fails:
        _tfa_fails.pop()


def _check_second_factor(code: str) -> bool:
    """App-Code oder Notfall-Code pruefen und sofort verbrauchen. Liest den
    aktuellen Stand selbst und enthaelt kein await: im Event-Loop laeuft das
    ununterbrochen, zwei gleichzeitige Anfragen koennen denselben Code also
    nicht beide benutzen."""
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


def _back(path: str, msg: str | None = None) -> RedirectResponse:
    if msg:
        path += ("&" if "?" in path else "?") + "msg=" + msg
    return RedirectResponse(path, status_code=303)


async def _form(request: Request):
    """Formular lesen + CSRF pruefen. Liefert (form, None) oder (None, Antwort)."""
    form = await request.form(max_files=50, max_fields=200)
    if not security.csrf_ok(request.cookies.get(COOKIE), form.get("csrf")):
        return None, _back("/", "adm.bad_request")
    return form, None


def _ctx(request: Request) -> dict:
    msg = request.query_params.get("msg")
    adm = db.get_admin()
    return {
        "csrf": security.csrf_token(request.cookies.get(COOKIE, "")),
        "msg": msg if msg in _MSG_KEYS else None,
        "public_url": config.PUBLIC_URL,
        "admin": True,
        "admin_name": adm["username"] if adm else "",
        "tfa_on": bool(adm and adm["totp_secret"]),
    }


def _dashboard(request: Request, extra: dict | None = None):
    shares = db.list_shares()
    users = []
    for u in db.list_users():
        users.append({"row": u, "share_ids": db.user_share_ids(u["id"]),
                      "devices": db.list_devices(u["id"])})
    ctx = _ctx(request)
    ctx.update({"shares": [{"row": s, "count": len(web.list_files(s["name"])),
                            "has_catalog": os.path.isfile(os.path.join(security.share_dir(s["name"]), "catalog.json"))}
                           for s in shares],
                "users": users, "active": "home",
                "link_count": sum(1 for l in db.list_links() if links.is_usable(l))})
    ctx.update(extra or {})
    return web.render(request, "admin_index.html", ctx)


def create_app() -> FastAPI:
    # Kein Telemetrie-Export, auch nicht ueber OTEL_*-Umgebungsvariablen.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, telemetry={"auto_configure": False})
    web.harden(app, big_paths=r"^(/folders/[a-z0-9-]+/upload|/links)$", big_limit_mb=config.MAX_UPLOAD_MB)
    app.add_middleware(AdminHostGuard)
    app.mount("/_static", StaticFiles(directory=web.STATIC_DIR), name="static")

    @app.get("/_lang")
    def set_lang(l: str = "en", next: str = "/"):
        target = next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"
        resp = RedirectResponse(target, status_code=303)
        if l in i18n.LANGS:
            resp.set_cookie("lang", l, max_age=365 * 24 * 3600, samesite="lax", httponly=True)
        return resp

    # --- Einrichtung / Anmelden ---------------------------------------------

    @app.get("/")
    def index(request: Request):
        if not db.get_admin():
            return web.render(request, "admin_setup.html", {"error": None})
        if not _admin_session(request):
            return web.render(request, "login.html", {"error": None, "admin": True})
        return _dashboard(request)

    @app.post("/_setup")
    async def setup(request: Request):
        if db.get_admin():
            return _back("/")
        form = await request.form()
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
        # Nur anlegen, nie ueberschreiben: zwei gleichzeitige Einrichtungen
        # koennen sich so nicht gegenseitig das Konto wegnehmen.
        if not db.create_admin(username, pw_hash):
            return _back("/")
        resp = _back("/")
        _set_cookie(resp, request, db.get_admin())
        return resp

    def _secure(request: Request) -> bool:
        peer = request.client.host if request.client else None
        return request.url.scheme == "https" or (
            security.from_trusted_proxy(peer)
            and request.headers.get("x-forwarded-proto", "").lower() == "https")

    def _set_cookie(resp, request: Request, adm):
        resp.set_cookie(COOKIE, security.make_session("admin", 1, _session_key(adm),
                                                      security.ADMIN_SESSION_MAX_AGE),
                        max_age=security.ADMIN_SESSION_MAX_AGE, httponly=True, samesite="strict",
                        secure=_secure(request), path="/")
        resp.delete_cookie(PENDING_COOKIE, path="/")

    def _locked_page(request: Request):
        return web.render(request, "login.html", {"error": "login.locked", "admin": True}, status=429)

    @app.post("/_login")
    async def login(request: Request):
        ip = web.ip_of(request)
        form = await request.form()
        # Versuch VOR dem Pruefen verbuchen: parallele Anfragen ueberholen die Sperre nicht.
        if not security.try_attempt(ip):
            return _locked_page(request)
        adm = db.get_admin()
        username = str(form.get("username", "")).strip()
        pw = str(form.get("password", ""))
        ok = await run_in_threadpool(
            lambda: bool(adm) and security.verify_password_limited(pw, adm["pw_hash"]))
        if ok and username == adm["username"]:
            security.refund(ip)
            if adm["totp_secret"]:
                # Passwort stimmt - jetzt noch der Code aus der App.
                resp = web.render(request, "admin_2fa_login.html", {"error": None, "admin": True})
                resp.set_cookie(PENDING_COOKIE,
                                security.make_session("admin2fa", 1, _session_key(adm), PENDING_MAX_AGE),
                                max_age=PENDING_MAX_AGE, httponly=True, samesite="strict",
                                secure=_secure(request), path="/")
                return resp
            resp = _back("/")
            _set_cookie(resp, request, adm)
            return resp
        return web.render(request, "login.html", {"error": "login.error", "admin": True}, status=403)

    @app.post("/_login2")
    async def login_second(request: Request):
        ip = web.ip_of(request)
        form = await request.form()
        adm = db.get_admin()
        sess = security.read_session(request.cookies.get(PENDING_COOKIE), "admin2fa")
        if not adm or not adm["totp_secret"] or not sess or not security.session_matches(sess[1], _session_key(adm)):
            return _back("/")
        if not security.try_attempt(ip) or not _tfa_attempt():
            return _locked_page(request)
        # Ab hier kein await mehr bis zum Speichern: pruefen + verbrauchen ist atomar.
        if _check_second_factor(str(form.get("code", ""))):
            security.refund(ip)
            _tfa_refund()
            db.bump_admin_epoch()
            resp = _back("/")
            _set_cookie(resp, request, db.get_admin())
            return resp
        return web.render(request, "admin_2fa_login.html", {"error": "tfa.err_code", "admin": True}, status=403)

    @app.post("/_logout")
    async def logout(request: Request):
        if _admin_session(request):
            form, err = await _form(request)
            if not err:
                db.bump_admin_epoch()  # gestohlene Kopien des Cookies werden wertlos
        resp = _back("/")
        resp.delete_cookie(COOKIE, path="/")
        resp.delete_cookie(PENDING_COOKIE, path="/")
        return resp

    # --- 2-Wege-Anmeldung einrichten -----------------------------------------

    @app.get("/_2fa")
    def tfa_page(request: Request):
        adm = _admin_session(request)
        if not adm:
            return _back("/")
        ctx = _ctx(request)
        ctx["admin"] = True
        ctx["enabled"] = bool(adm["totp_secret"])
        ctx["recovery_left"] = len(json.loads(adm["recovery"] or "[]"))
        if not adm["totp_secret"]:
            secret = adm["totp_pending"] or totp.new_secret()
            if not adm["totp_pending"]:
                db.set_admin_totp_pending(secret)
            ctx["secret"] = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
            ctx["qr"] = totp.qr_svg_data_uri(totp.provisioning_uri(secret, adm["username"]))
        return web.render(request, "admin_2fa.html", ctx)

    @app.post("/_2fa/enable")
    async def tfa_enable(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        adm = db.get_admin()
        if adm["totp_secret"] or not adm["totp_pending"]:
            return _back("/_2fa")
        counter = totp.verify(adm["totp_pending"], str(form.get("code", "")), 0)
        if counter is None:
            return _back("/_2fa", "tfa.err_code")
        codes = totp.new_recovery_codes()
        db.set_admin_totp(adm["totp_pending"], json.dumps([totp.hash_recovery(c) for c in codes]), counter)
        # Alle anderen (evtl. frueher gestohlenen) Sitzungen beenden, diese neu ausstellen.
        db.bump_admin_epoch()
        ctx = _ctx(request)
        ctx.update({"admin": True, "enabled": True, "recovery_codes": codes, "recovery_left": len(codes)})
        ctx["msg"] = "tfa.enabled"
        resp = web.render(request, "admin_2fa.html", ctx)
        _set_cookie(resp, request, db.get_admin())
        return resp

    @app.post("/_2fa/disable")
    async def tfa_disable(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        ip = web.ip_of(request)
        if not security.try_attempt(ip) or not _tfa_attempt():
            return _back("/_2fa", "tfa.err_code")
        adm = db.get_admin()
        pw_ok = await run_in_threadpool(security.verify_password_limited, str(form.get("password", "")),
                                        adm["pw_hash"])
        if not pw_ok or not _check_second_factor(str(form.get("code", ""))):
            return _back("/_2fa", "tfa.err_code")
        security.refund(ip)
        _tfa_refund()
        db.set_admin_totp(None, "[]", 0)
        db.bump_admin_epoch()
        resp = _back("/_2fa", "tfa.disabled")
        _set_cookie(resp, request, db.get_admin())
        return resp

    @app.get("/_password")
    def password_page(request: Request):
        if not _admin_session(request):
            return _back("/")
        return web.render(request, "admin_password.html", _ctx(request))

    @app.post("/_password")
    async def change_password(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        ip = web.ip_of(request)
        if not security.try_attempt(ip):
            return _back("/_password", "adm.err_current")
        adm = db.get_admin()
        cur, pw, pw2 = (str(form.get(k, "")) for k in ("current", "password", "password2"))
        if not await run_in_threadpool(security.verify_password_limited, cur, adm["pw_hash"]):
            return _back("/_password", "adm.err_current")
        security.refund(ip)
        if len(pw) < security.MIN_PASSWORD_LEN:
            return _back("/_password", "adm.pw_min")
        if pw != pw2:
            return _back("/_password", "adm.pw_mismatch")
        pw_hash = await run_in_threadpool(security.hash_password_limited, pw)
        db.set_admin(adm["username"], pw_hash)
        resp = _back("/_password", "adm.done")
        _set_cookie(resp, request, db.get_admin())
        return resp

    # --- Ordner -------------------------------------------------------------

    @app.post("/folders")
    async def create_folder(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        name = str(form.get("name", "")).strip().lower()
        if not db.SHARE_RE.match(name):
            return _back("/", "adm.err_name")
        try:
            db.create_share(name)
        except sqlite3.IntegrityError:
            return _back("/", "adm.err_exists")
        os.makedirs(security.share_dir(name), exist_ok=True)
        return _back(f"/folders/{name}", "adm.done")

    def _share_or_none(name: str):
        return db.get_share(name) if db.SHARE_RE.match(name) else None

    @app.get("/folders/{name}")
    def folder(request: Request, name: str):
        if not _admin_session(request):
            return _back("/")
        share = _share_or_none(name)
        if not share:
            return _back("/")
        files = web.list_files(name)
        ctx = _ctx(request)
        ctx.update({"share": share, "files": files, "active": "home",
                    "has_catalog": any(f["name"] == "catalog.json" for f in files),
                    "max_mb": config.MAX_UPLOAD_MB})
        return web.render(request, "admin_folder.html", ctx)

    @app.post("/folders/{name}/delete")
    async def delete_folder(request: Request, name: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        share = _share_or_none(name)
        if share:
            db.delete_share(share["id"])
            await run_in_threadpool(shutil.rmtree, security.share_dir(name), True)
            security.basic_cache_clear()
        return _back("/", "adm.done")

    @app.post("/folders/{name}/upload")
    async def upload(request: Request, name: str):
        if not _admin_session(request):
            return _back("/")
        share = _share_or_none(name)
        if not share:
            return _back("/")
        limit = config.MAX_UPLOAD_MB * 1024 * 1024
        length = request.headers.get("content-length")
        # Ohne Laengenangabe (chunked) koennte der Koerper vor jeder Pruefung
        # unbegrenzt auf die Platte gepuffert werden - Browser senden sie immer.
        if not length or not length.isdigit() or int(length) > limit * 1.05 + 1_000_000:
            return _back(f"/folders/{name}", "adm.err_too_big")
        form, err = await _form(request)
        if err:
            return err
        target_dir = security.share_dir(name)
        os.makedirs(target_dir, exist_ok=True)
        msg = "adm.done"
        for item in form.getlist("files"):
            if not hasattr(item, "filename"):
                continue
            fname = security.clean_filename(item.filename)
            dest = security.file_path(name, fname) if fname else None
            if not dest:
                msg = "adm.err_file"
                continue
            # Erst in eine versteckte Datei schreiben, dann umbenennen: so
            # sieht niemand eine halb geschriebene Datei.
            tmp = os.path.join(target_dir, f".upload-{uuid.uuid4().hex}.part")
            written = 0
            too_big = False
            out = await run_in_threadpool(open, tmp, "wb")
            try:
                while chunk := await item.read(1024 * 1024):
                    written += len(chunk)
                    if written > limit:
                        too_big = True
                        break
                    await run_in_threadpool(out.write, chunk)
            finally:
                await run_in_threadpool(out.close)
            if too_big:
                os.remove(tmp)
                msg = "adm.err_too_big"
                continue
            await run_in_threadpool(os.replace, tmp, dest)
        return _back(f"/folders/{name}", msg)

    @app.get("/folders/{name}/files/{filename}")
    def admin_download(request: Request, name: str, filename: str):
        if not _admin_session(request) or not _share_or_none(name):
            return Response("Not found", status_code=404)
        path = security.file_path(name, filename)
        if not path or not os.path.isfile(path):
            return Response("Not found", status_code=404)
        return FileResponse(path, media_type="application/octet-stream", filename=filename)

    @app.post("/folders/{name}/files/{filename}/delete")
    async def delete_file(request: Request, name: str, filename: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        if _share_or_none(name):
            path = security.file_path(name, filename)
            if path and os.path.isfile(path):
                os.remove(path)
        return _back(f"/folders/{name}", "adm.done")

    # --- Freunde ------------------------------------------------------------

    @app.post("/friends")
    async def create_friend(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        name = str(form.get("name", "")).strip()
        if not db.USER_RE.match(name):
            return _back("/", "adm.err_name")
        if db.get_user_by_name(name):
            return _back("/", "adm.err_exists")
        pw = security.generate_password()
        uid = db.create_user(name, await run_in_threadpool(security.hash_password, pw))
        share_ids = {int(s) for s in form.getlist("shares") if str(s).isdigit()}
        valid = {s["id"] for s in db.list_shares()}
        db.set_user_shares(uid, share_ids & valid)
        return _dashboard(request, {"new_password": {"name": name, "password": pw}})

    def _user_or_none(user_id: str):
        return db.get_user(int(user_id)) if user_id.isdigit() else None

    @app.post("/friends/{user_id}/access")
    async def friend_access(request: Request, user_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            share_ids = {int(s) for s in form.getlist("shares") if str(s).isdigit()}
            valid = {s["id"] for s in db.list_shares()}
            db.set_user_shares(user["id"], share_ids & valid)
        return _back("/", "adm.done")

    @app.post("/friends/{user_id}/toggle")
    async def friend_toggle(request: Request, user_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            db.set_user_enabled(user["id"], not user["enabled"])
            security.basic_cache_clear()
        return _back("/", "adm.done")

    @app.post("/friends/{user_id}/password")
    async def friend_password(request: Request, user_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        user = _user_or_none(user_id)
        if not user:
            return _back("/")
        pw = security.generate_password()
        db.set_user_password(user["id"], await run_in_threadpool(security.hash_password, pw))
        security.basic_cache_clear()
        return _dashboard(request, {"new_password": {"name": user["name"], "password": pw}})

    @app.post("/friends/{user_id}/delete")
    async def friend_delete(request: Request, user_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            db.delete_user(user["id"])
            security.basic_cache_clear()
        return _back("/", "adm.done")

    # --- Teilen-Links -------------------------------------------------------

    def _links_page(request: Request, extra: dict | None = None):
        ctx = _ctx(request)
        rows = []
        for link in db.list_links():
            url = f"{config.PUBLIC_URL}/s/{link['token']}"
            pw = security.unseal(link["pw_sealed"])
            rows.append({"row": link, "usable": links.is_usable(link), "url": url, "pw": pw,
                         "url_pw": f"{url}#pw={pw}" if pw else None})
        new = request.query_params.get("new", "")
        ctx.update({"new_id": int(new) if new.isdigit() else None})
        ctx.update({"active": "links", "links": rows, "max_mb": config.MAX_UPLOAD_MB,
                    "has_url": config.PUBLIC_URL.startswith("https://")})
        ctx.update(extra or {})
        return web.render(request, "admin_links.html", ctx)

    @app.get("/links")
    def links_page(request: Request):
        if not _admin_session(request):
            return _back("/")
        links.cleanup()  # Liste immer aktuell zeigen
        return _links_page(request)

    @app.post("/links")
    async def link_create(request: Request):
        if not _admin_session(request):
            return _back("/")
        length = request.headers.get("content-length")
        if not length or not length.isdigit():
            return _back("/links", "adm.err_too_big")
        form, err = await _form(request)
        if err:
            return err
        item = form.get("file")
        fname = security.clean_filename(getattr(item, "filename", None))
        if not item or not hasattr(item, "read") or not fname:
            return _back("/links", "links.err_file")
        seconds = links.VALIDITY.get(str(form.get("valid", "")), links.VALIDITY["7d"])
        max_dl = links.MAX_DL.get(str(form.get("max", "")), 1)
        note = str(form.get("note", "")).strip()[:80]
        password = security.generate_password()
        token = links.new_token()
        link_id = db.create_link(token, fname, 0, security.hash_device_secret(password), note,
                                 int(time.time()) + seconds, max_dl, security.seal(password))
        target_dir = links.link_dir(link_id)
        os.makedirs(target_dir, exist_ok=True)
        tmp = os.path.join(target_dir, ".upload.part")
        limit = config.MAX_UPLOAD_MB * 1024 * 1024
        written = 0
        out = await run_in_threadpool(open, tmp, "wb")
        try:
            while chunk := await item.read(1024 * 1024):
                written += len(chunk)
                if written > limit:
                    break
                await run_in_threadpool(out.write, chunk)
        finally:
            await run_in_threadpool(out.close)
        if written > limit or written == 0:
            links.remove(link_id)
            return _back("/links", "adm.err_too_big" if written else "links.err_file")
        await run_in_threadpool(os.replace, tmp, os.path.join(target_dir, "file"))
        db.x("UPDATE links SET size = ? WHERE id = ?", (written, link_id))
        return _back("/links", f"links.ok&new={link_id}")

    @app.post("/links/{link_id}/delete")
    async def link_delete(request: Request, link_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        if link_id.isdigit():
            links.remove(int(link_id))
        return _back("/links", "adm.done")

    # --- Geraet per Code verbinden -----------------------------------------

    @app.post("/pair")
    async def pair(request: Request):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        parts = pairing.split_code(str(form.get("code", "")))
        if not parts:
            return _back("/", "pair.err_code")
        if not config.PUBLIC_URL.startswith("https://"):
            return _back("/", "pair.err_url")
        share_id = str(form.get("share", ""))
        share = next((s for s in db.list_shares() if str(s["id"]) == share_id), None)
        if not share or not os.path.isfile(os.path.join(security.share_dir(share["name"]), "catalog.json")):
            return _back("/", "pair.err_folder")
        label = str(form.get("device", "")).strip()[:40] or "SelfStore"

        friend = str(form.get("friend", ""))
        created_user = None
        if friend == "new":
            name = str(form.get("new_name", "")).strip()
            if not db.USER_RE.match(name):
                return _back("/", "adm.err_name")
            if db.get_user_by_name(name):
                return _back("/", "adm.err_exists")
            # Konto-Passwort zufaellig und ungenutzt: angemeldet wird mit dem
            # Geraete-Passwort. Fuer den Browser gibt es "Neues Passwort".
            acc_hash = await run_in_threadpool(security.hash_password, security.generate_password())
            try:
                created_user = db.create_user(name, acc_hash)
            except sqlite3.IntegrityError:
                return _back("/", "adm.err_exists")
            user = db.get_user(created_user)
        else:
            user = _user_or_none(friend)
            if not user:
                return _back("/", "adm.err_name")
            if len(db.list_devices(user["id"])) >= MAX_DEVICES:
                return _back("/", "pair.err_devices")

        dev_pw = security.generate_password()
        dev_id = db.create_device(user["id"], label, security.hash_device_secret(dev_pw))
        payload = {"url": f"{config.PUBLIC_URL}/{share['name']}/catalog.json",
                   "user": user["name"], "pw": dev_pw, "label": f"{config.APP_NAME} · {share['name']}"}
        try:
            await run_in_threadpool(pairing.send, parts[0], parts[1], payload)
        except pairing.PairError:
            db.delete_device(dev_id)
            if created_user:
                db.delete_user(created_user)
            return _back("/", "pair.err_send")
        db.set_user_shares(user["id"], db.user_share_ids(user["id"]) | {share["id"]})
        return _back("/", "pair.ok")

    @app.post("/devices/{device_id}/delete")
    async def device_delete(request: Request, device_id: str):
        if not _admin_session(request):
            return _back("/")
        form, err = await _form(request)
        if err:
            return err
        if device_id.isdigit():
            db.delete_device(int(device_id))
            security.basic_cache_clear()
        return _back("/", "adm.done")

    return app

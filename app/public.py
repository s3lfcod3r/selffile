"""Oeffentliche Seite: nur Ausliefern. Hier gibt es bewusst keinen Weg, etwas
hochzuladen, zu aendern oder zu loeschen.

Anmeldung auf zwei Arten:
- Apps (SelfStore) schicken bei jeder Anfrage "Authorization: Basic ...".
- Im Browser gibt es ein normales Anmeldeformular mit Sitzungs-Cookie.

Fehlgeschlagene Anmeldungen antworten mit 403 statt 401: manche Reverse-Proxys
sperren Adressen bei 401 sofort, ein Vertipper eines Freundes soll aber nicht
gleich zur 7-Tage-Sperre fuehren. Gegen Raten schuetzt die eigene Sperre
(FAIL_LIMIT Fehlversuche -> LOCK_MINUTES gesperrt).
"""
import mimetypes
import os
import time

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import config, db, links, security, web

COOKIE = "sf_session"
_INLINE_TYPES = {
    ".json": "application/json",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".txt": "text/plain; charset=utf-8",
}
_DOWNLOAD_TYPES = {".apk": "application/vnd.android.package-archive"}

_last_touch: dict[int, float] = {}


def _touch(user_id: int) -> None:
    now = time.time()
    if now - _last_touch.get(user_id, 0) > 60:
        _last_touch[user_id] = now
        db.touch_user(user_id)


class AuthResult:
    def __init__(self, user=None, tried=False, locked=False):
        self.user = user
        self.tried = tried      # es wurden Zugangsdaten mitgeschickt
        self.locked = locked


def _credential_ok(user, pw: str) -> tuple[str, int | None] | None:
    """Passwort gegen das Konto-Passwort und die Geraete-Passwoerter pruefen.
    Liefert (passender Hash, Geraete-ID oder None)."""
    if security.verify_password_limited(pw, user["pw_hash"]):
        return user["pw_hash"], None
    for dev in db.list_devices(user["id"]):
        if security.is_fast_hash(dev["pw_hash"]):
            if security.verify_password(pw, dev["pw_hash"]):
                return dev["pw_hash"], dev["id"]
        elif security.verify_password_limited(pw, dev["pw_hash"]):
            # Altes Format (bis 0.2.0): einmalig auf den schnellen Hash umstellen.
            new_hash = security.hash_device_secret(pw)
            db.set_device_hash(dev["id"], new_hash)
            return new_hash, dev["id"]
    return None


def _still_valid(user, cred_hash: str) -> bool:
    if user["pw_hash"] == cred_hash:
        return True
    return any(d["pw_hash"] == cred_hash for d in db.list_devices(user["id"]))


_last_dev_touch: dict[int, float] = {}


def _touch_device(device_id: int | None) -> None:
    if device_id is None:
        return
    now = time.time()
    if now - _last_dev_touch.get(device_id, 0) > 60:
        _last_dev_touch[device_id] = now
        db.touch_device(device_id)


def authenticate(request: Request) -> AuthResult:
    ip = web.ip_of(request)
    header = request.headers.get("authorization")
    creds = security.parse_basic(header)
    if creds is not None:
        if security.is_locked(ip):
            return AuthResult(tried=True, locked=True)
        cached = security.basic_cache_get(header)
        if cached:
            user = db.get_user(cached[0])
            if user and user["enabled"] and _still_valid(user, cached[1]):
                _touch(user["id"])
                return AuthResult(user=user, tried=True)
        # Versuch vor dem Pruefen verbuchen (gegen parallele Rate-Wellen).
        if not security.try_attempt(ip):
            return AuthResult(tried=True, locked=True)
        name, pw = creds
        user = db.get_user_by_name(name)
        match = _credential_ok(user, pw) if user else None
        if match and user["enabled"]:
            security.refund(ip)
            security.basic_cache_put(header, user["id"], match[0])
            _touch(user["id"])
            _touch_device(match[1])
            return AuthResult(user=user, tried=True)
        if not user:
            security.burn_time_limited(pw)
        return AuthResult(tried=True)

    sess = security.read_session(request.cookies.get(COOKIE), "user")
    if sess:
        user = db.get_user(sess[0])
        if user and user["enabled"] and security.session_matches(sess[1], user["pw_hash"]):
            _touch(user["id"])
            return AuthResult(user=user)
    return AuthResult()


def _content_type(filename: str) -> tuple[str, bool]:
    ext = os.path.splitext(filename)[1].lower()
    if ext in _INLINE_TYPES:
        return _INLINE_TYPES[ext], True
    if ext in _DOWNLOAD_TYPES:
        return _DOWNLOAD_TYPES[ext], False
    # Alles andere (auch .html/.svg) nur als Download - nie im Browser
    # unter unserer Adresse ausfuehren lassen.
    guess = mimetypes.guess_type(filename)[0] or ""
    if guess.startswith(("video/", "audio/")) or guess in ("application/pdf", "application/zip"):
        return guess, False
    return "application/octet-stream", False


def _is_https(request: Request) -> bool:
    if request.url.scheme == "https" or config.PUBLIC_URL.startswith("https"):
        return True
    peer = request.client.host if request.client else None
    return (security.from_trusted_proxy(peer)
            and request.headers.get("x-forwarded-proto", "").lower() == "https")


def create_app() -> FastAPI:
    # Kein Telemetrie-Export, auch nicht ueber OTEL_*-Umgebungsvariablen.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, telemetry={"auto_configure": False})
    web.harden(app)
    app.mount("/_static", StaticFiles(directory=web.STATIC_DIR), name="static")

    @app.get("/_health")
    def health():
        return {"ok": True}

    @app.get("/robots.txt")
    def robots():
        return PlainTextResponse("User-agent: *\nDisallow: /\n")

    @app.get("/_lang")
    def set_lang(l: str = "en", next: str = "/"):
        target = next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"
        resp = RedirectResponse(target, status_code=303)
        if l in web.i18n.LANGS:
            resp.set_cookie("lang", l, max_age=365 * 24 * 3600, samesite="lax", httponly=True)
        return resp

    @app.get("/")
    def index(request: Request):
        auth = authenticate(request)
        if auth.locked:
            return web.render(request, "login.html", {"error": "login.locked"}, status=429)
        if not auth.user:
            return web.render(request, "login.html", {"error": "login.error" if auth.tried else None},
                              status=403 if auth.tried else 200)
        shares = [{"name": s["name"], "files": web.list_files(s["name"])}
                  for s in db.shares_for_user(auth.user["id"])]
        base = config.PUBLIC_URL or str(request.base_url).rstrip("/")
        return web.render(request, "public_index.html",
                          {"user": auth.user, "shares": shares, "base_url": base})

    @app.post("/_login")
    def login(request: Request, username: str = Form(""), password: str = Form("")):
        ip = web.ip_of(request)
        if not security.try_attempt(ip):
            return web.render(request, "login.html", {"error": "login.locked"}, status=429)
        user = db.get_user_by_name(username.strip())
        if user and security.verify_password_limited(password, user["pw_hash"]) and user["enabled"]:
            security.refund(ip)
            resp = RedirectResponse("/", status_code=303)
            resp.set_cookie(COOKIE, security.make_session("user", user["id"], user["pw_hash"]),
                            max_age=security.SESSION_MAX_AGE, httponly=True, samesite="lax",
                            secure=_is_https(request),
                            path="/")
            return resp
        if not user:
            security.burn_time_limited(password)
        return web.render(request, "login.html", {"error": "login.error"}, status=403)

    @app.post("/_logout")
    def logout():
        resp = RedirectResponse("/", status_code=303)
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # --- Teilen-Links (vor der Ordner-Route registrieren!) -------------------

    LINK_COOKIE = "sf_link"
    LINK_SESSION = 60 * 60

    def _link_or_none(token: str):
        if not token or len(token) > 64:
            return None
        link = db.get_link_by_token(token)
        return link if link and links.is_usable(link) else None

    def _invalid(request: Request):
        return web.render(request, "link_page.html", {"state": "invalid"}, status=404)

    def _link_ctx(link):
        left = (link["max_downloads"] - link["downloads"]) if link["max_downloads"] else None
        return {"name": link["filename"], "size": link["size"], "expires": link["expires_at"], "left": left}

    @app.get("/s/{token}")
    def link_page(request: Request, token: str):
        link = _link_or_none(token)
        if not link:
            return _invalid(request)
        # Ohne Passwort verraet die Seite nicht einmal den Dateinamen.
        return web.render(request, "link_page.html", {"state": "ask", "token": token, "error": None})

    @app.post("/s/{token}")
    def link_unlock(request: Request, token: str, password: str = Form("")):
        ip = web.ip_of(request)
        link = _link_or_none(token)
        if not link:
            return _invalid(request)
        if not security.try_attempt(ip):
            return web.render(request, "link_page.html", {"state": "ask", "token": token,
                                                          "error": "login.locked"}, status=429)
        if not links.check_password(link, password.strip()):
            db.note_link_failure(link["id"])
            return web.render(request, "link_page.html", {"state": "ask", "token": token,
                                                          "error": "login.error"}, status=403)
        security.refund(ip)
        nonce = links.new_grant(link["id"])
        ctx = {"state": "ready", "token": token}
        ctx.update(_link_ctx(link))
        resp = web.render(request, "link_page.html", ctx)
        resp.set_cookie(LINK_COOKIE,
                        security.make_session("link", link["id"], f'{link["pw_hash"]}:{nonce}', LINK_SESSION),
                        max_age=LINK_SESSION, httponly=True, samesite="strict",
                        secure=_is_https(request), path=f"/s/{token}")
        resp.set_cookie(LINK_COOKIE + "_n", nonce, max_age=LINK_SESSION, httponly=True, samesite="strict",
                        secure=_is_https(request), path=f"/s/{token}")
        return resp

    @app.get("/s/{token}/download")
    def link_download(request: Request, token: str):
        if not token or len(token) > 64:
            return _invalid(request)
        link = db.get_link_by_token(token)
        nonce = request.cookies.get(LINK_COOKIE + "_n", "")
        sess = security.read_session(request.cookies.get(LINK_COOKIE), "link")
        if (not link or not nonce or not sess or sess[0] != link["id"]
                or not security.session_matches(sess[1], f'{link["pw_hash"]}:{nonce}')):
            return _invalid(request)
        if link["expires_at"] <= time.time() or not os.path.isfile(links.file_of(link)):
            return _invalid(request)
        # Erster Abruf dieser Freischaltung zaehlt (atomar), Fortsetzen nicht -
        # egal welcher Range-Kopf: die Grenze haengt an der Freischaltung.
        resume = bool(request.headers.get("range"))
        if not db.use_grant(nonce, link["id"], links.GRANT_MAX_AGE, resume=resume):
            return _invalid(request)
        ctype, _ = _content_type(link["filename"])
        return FileResponse(links.file_of(link), media_type=ctype, filename=link["filename"],
                            content_disposition_type="attachment",
                            headers={"Cache-Control": "private, no-store"})

    @app.api_route("/{share}/{filename}", methods=["GET", "HEAD"])
    def get_file(request: Request, share: str, filename: str):
        auth = authenticate(request)
        if auth.locked:
            return JSONResponse({"error": "locked"}, status_code=429,
                                headers={"Retry-After": str(config.LOCK_MINUTES * 60)})
        if not auth.user:
            return JSONResponse({"error": "forbidden"}, status_code=403)
        # Kein Unterschied zwischen "gibt es nicht" und "darfst du nicht":
        # so laesst sich nicht abtasten, welche Ordner es gibt.
        if not db.SHARE_RE.match(share) or not db.user_may_read(auth.user["id"], share):
            return JSONResponse({"error": "not found"}, status_code=404)
        path = security.file_path(share, filename)
        if not path or not os.path.isfile(path):
            return JSONResponse({"error": "not found"}, status_code=404)
        ctype, inline = _content_type(filename)
        return FileResponse(path, media_type=ctype, filename=filename,
                            content_disposition_type="inline" if inline else "attachment",
                            headers={"Cache-Control": "private, no-cache"})

    @app.get("/{share}")
    def share_root(share: str):
        return RedirectResponse("/", status_code=303)

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        return Response("Not found", status_code=404, media_type="text/plain")

    return app

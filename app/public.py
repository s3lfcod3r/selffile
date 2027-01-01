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
import zipfile
from urllib.parse import quote

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import (FileResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response,
                                 StreamingResponse)
from starlette.staticfiles import StaticFiles

from . import config, db, gate, links, security, server_files, web
from .micro import App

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
    # SelfStore-Nutzer: nur Geraeteschluessel, nie ein Konto-Passwort.
    if user["kind"] != "store" and security.verify_password_limited(pw, user["pw_hash"]):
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

    user = _session_user(request)
    if user:
        _touch(user["id"])
        return AuthResult(user=user)
    return AuthResult()


def _session_key(user) -> str:
    # Passwortwechsel UND Abmelden (epoch) machen alte Browser-Sitzungen ungueltig.
    return f'{user["pw_hash"]}:{user["epoch"]}'


def _session_user(request: Request):
    """Freund mit gueltigem Browser-Cookie oder None."""
    sess = security.read_session(request.cookies.get(COOKIE), "user")
    if not sess:
        return None
    user = db.get_user(sess[0])
    if (user and user["enabled"] and user["kind"] == "friend"
            and security.session_matches(sess[1], _session_key(user))):
        return user
    return None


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


def create_app() -> App:
    app = App()
    web.harden(app)
    app.mount("/_static", StaticFiles(directory=web.STATIC_DIR), name="static")

    @app.get("/_health")
    def health(request):
        return JSONResponse({"ok": True})

    @app.get("/_gate")
    def forward_auth(request):
        # Pruefdienst fuer den Reverse-Proxy (siehe gate.py). Antwortet nur dem
        # in TRUSTED_PROXIES eingetragenen Proxy - sonst so, als gaebe es ihn nicht.
        peer = request.client.host if request.client else None
        h = request.headers
        visitor = gate.visitor_of(peer, h.get("x-forwarded-for"), h.get("x-real-ip"))
        if visitor is None:
            return Response("Not found", status_code=404, media_type="text/plain")
        uri = h.get("x-forwarded-uri")
        ok = bool(uri) and gate.allowed(h.get("x-forwarded-method", "GET"), uri, visitor,
                                        h.get("authorization"))
        return Response(status_code=204 if ok else 403, headers={"Cache-Control": "no-store"})

    @app.get("/robots.txt")
    def robots(request):
        return PlainTextResponse("User-agent: *\nDisallow: /\n")

    @app.get("/_lang")
    def set_lang(request):
        return web.lang_redirect(request)

    @app.get("/")
    def index(request):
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
    async def login(request):
        form = await request.form()
        username, password = str(form.get("username", "")), str(form.get("password", ""))
        ip = web.ip_of(request)
        if not security.try_attempt(ip):
            return web.render(request, "login.html", {"error": "login.locked"}, status=429)
        user = db.get_user_by_name(username.strip())
        # SelfStore-Nutzer koennen sich nie im Browser anmelden - nur ihre Geraete.
        if user and user["kind"] == "store":
            user = None
        ok = await run_in_threadpool(
            lambda: bool(user) and security.verify_password_limited(password, user["pw_hash"]))
        if ok and user["enabled"]:
            security.refund(ip)
            resp = RedirectResponse("/", status_code=303)
            resp.set_cookie(COOKIE, security.make_session("user", user["id"], _session_key(user)),
                            max_age=security.SESSION_MAX_AGE, httponly=True, samesite="lax",
                            secure=_is_https(request), path="/")
            return resp
        if not user:
            await run_in_threadpool(security.burn_time_limited, password)
        return web.render(request, "login.html", {"error": "login.error"}, status=403)

    @app.post("/_logout")
    def logout(request):
        # Abmelden macht das Cookie wirklich ungueltig (auch eine gestohlene Kopie).
        # SameSite=Lax: fremde Seiten koennen so niemanden abmelden.
        user = _session_user(request)
        if user:
            db.bump_user_epoch(user["id"])
        resp = RedirectResponse("/", status_code=303)
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # --- Teilen-Links (vor der Ordner-Route registrieren!) -------------------

    LINK_COOKIE = "sf_link"

    def _link_or_none(token: str):
        if not token or len(token) > 64:
            return None
        link = db.get_link_by_token(token)
        return link if link and links.is_usable(link) else None

    def _invalid(request):
        return web.render(request, "link_page.html", {"state": "invalid"}, status=404)

    def _ready_ctx(link, token):
        files = [dict(f) for f in db.link_files(link["id"])]
        for f in files:
            f["preview"] = bool(_preview_type(f["name"])) and f["size"] <= PREVIEW_MAX
        left = (link["max_downloads"] - link["downloads"]) if link["max_downloads"] else None
        return {"state": "ready", "token": token, "files": files, "total": sum(f["size"] for f in files),
                "expires": link["expires_at"], "left": left,
                "resumable": link["src_kind"] == server_files.ZIP}

    @app.get("/s/{token}")
    def link_page(request, token):
        if not _link_or_none(token):
            return _invalid(request)
        # Ohne Passwort verraet die Seite nicht einmal die Dateinamen.
        return web.render(request, "link_page.html", {"state": "ask", "token": token, "error": None})

    @app.post("/s/{token}")
    async def link_unlock(request, token):
        form = await request.form()
        password = str(form.get("password", "")).strip()
        ip = web.ip_of(request)
        link = _link_or_none(token)
        if not link:
            return _invalid(request)
        if not security.try_attempt(ip):
            return web.render(request, "link_page.html", {"state": "ask", "token": token,
                                                          "error": "login.locked"}, status=429)
        if not await run_in_threadpool(links.check_password, link, password):
            db.note_link_failure(link["id"])
            return web.render(request, "link_page.html", {"state": "ask", "token": token,
                                                          "error": "login.error"}, status=403)
        security.refund(ip)
        nonce = links.new_grant(link["id"])
        max_age = links.grant_age(link)
        db.log_event("link_opened", link["note"] or link["filename"])
        resp = web.render(request, "link_page.html", _ready_ctx(link, token))
        resp.set_cookie(LINK_COOKIE,
                        security.make_session("link", link["id"], f'{link["pw_hash"]}:{nonce}', max_age),
                        max_age=max_age, httponly=True, samesite="strict",
                        secure=_is_https(request), path=f"/s/{token}")
        resp.set_cookie(LINK_COOKIE + "_n", nonce, max_age=max_age, httponly=True, samesite="strict",
                        secure=_is_https(request), path=f"/s/{token}")
        return resp

    def _session(request, token):
        """(link, nonce) fuer eine gueltige Freischaltung oder None - zaehlt noch nichts."""
        if not token or len(token) > 64:
            return None
        link = db.get_link_by_token(token)
        nonce = request.cookies.get(LINK_COOKIE + "_n", "")
        sess = security.read_session(request.cookies.get(LINK_COOKIE), "link")
        if (not link or not nonce or not sess or sess[0] != link["id"]
                or not security.session_matches(sess[1], f'{link["pw_hash"]}:{nonce}')):
            return None
        if link["expires_at"] <= time.time():
            return None
        return link, nonce

    def _claim(link, nonce, read_only: bool = False) -> bool:
        # Erster Abruf dieser Freischaltung zaehlt als EIN Download (atomar).
        return db.use_grant(nonce, link["id"], links.grant_age(link), resume=True, read_only=read_only)

    @app.get("/s/{token}/f/{idx}")
    def link_file(request, token, idx):
        read_only = request.method == "HEAD"
        g = _session(request, token)
        n = _small_int(idx)
        if not g or n is None:
            return _invalid(request)
        link, nonce = g
        meta = next((f for f in db.link_files(link["id"]) if f["idx"] == n), None)
        path = links.source_path(link, n) if meta else None
        if path and link["src_kind"] == server_files.PACK:
            return _packed(request, link, nonce, meta, path, read_only)
        if not path or not os.path.isfile(path):
            return _invalid(request)
        size = os.path.getsize(path)
        cap = size * 3 // 2 + 1
        rng = request.headers.get("range")
        if rng:
            # Fortsetzen: nur eine Spanne, nur fuer mit DIESER Freischaltung schon
            # begonnene Dateien, insgesamt hoechstens ~1,5x die Dateigroesse.
            want = _range_len(rng, size)
            if want is None or not db.grant_room(nonce, n, want, cap):
                return _invalid(request)
        else:
            # Kompletter Download: erst jetzt zaehlen, pro Freischaltung und Datei genau einmal.
            if not _claim(link, nonce, read_only=read_only) or not db.grant_take_file(
                    nonce, n, read_only=read_only):
                return _invalid(request)
        ctype, _ = _content_type(meta["name"])
        resp = MeteredFileResponse(path, media_type=ctype, filename=meta["name"],
                                   content_disposition_type="attachment",
                                   headers={"Cache-Control": "private, no-store"})
        resp.meter = (nonce, n, cap)
        return resp

    def _packed(request, link, nonce, meta, path, read_only):
        """Ordner/Datei vom Server beim Herunterladen packen. Nicht fortsetzbar,
        dafuer darf dieselbe Freischaltung bei einem Abbruch neu anfangen."""
        if request.headers.get("range"):
            return _invalid(request)
        try:
            entries = server_files.pack_entries(path)
        except server_files.ShareError:
            return _invalid(request)
        if not _claim(link, nonce, read_only=read_only) or not db.grant_take_start(
                nonce, meta["idx"], PACK_STARTS, read_only=read_only):
            return _invalid(request)
        # Stream-Name wie bei FileResponse: Umlaute per RFC 5987.
        headers = {"Content-Disposition": f"attachment; filename*=utf-8''{quote(meta['name'])}",
                   "Cache-Control": "private, no-store"}
        stream = iter(()) if read_only else _zip_stream(entries)
        return StreamingResponse(stream, media_type="application/zip", headers=headers)

    @app.get("/s/{token}/p/{idx}")
    def link_preview(request, token, idx):
        """Bild-Vorschau auf der Link-Seite. Nur echte Rasterbilder (kein SVG),
        nur mit gueltiger Freischaltung; der erste Abruf zaehlt als der Download
        dieser Freischaltung - Ansehen ist ja schon Herunterladen."""
        read_only = request.method == "HEAD"
        g = _session(request, token)
        n = _small_int(idx)
        if not g or n is None:
            return Response(status_code=404)
        link, nonce = g
        meta = next((f for f in db.link_files(link["id"]) if f["idx"] == n), None)
        path = links.file_path(link["id"], n) if meta else None
        ctype = _preview_type(meta["name"]) if meta else None
        if (not meta or not ctype or meta["size"] > PREVIEW_MAX or not os.path.isfile(path)
                or request.headers.get("range")
                or not _claim(link, nonce, read_only=read_only)
                or not db.grant_preview(nonce, n, meta["size"], meta["size"] * PREVIEW_VIEWS,
                                        read_only=read_only)):
            return Response(status_code=404)
        return FileResponse(path, media_type=ctype, filename=meta["name"], content_disposition_type="inline",
                            headers={"Cache-Control": "private, no-store",
                                     "Content-Security-Policy": "default-src 'none'; sandbox"})

    @app.get("/s/{token}/zip")
    def link_zip(request, token):
        read_only = request.method == "HEAD"
        g = _session(request, token)
        if not g:
            return _invalid(request)
        link, nonce = g
        files = [f for f in db.link_files(link["id"]) if os.path.isfile(links.file_path(link["id"], f["idx"]))]
        # "Alle als ZIP" nur mit frischer Freischaltung - sonst waere es ein zweiter Download.
        if not files or db.grant_has_files(nonce) or not _claim(link, nonce, read_only=read_only):
            return _invalid(request)
        for f in files:
            db.grant_take_file(nonce, f["idx"], f["size"], read_only=read_only)
        name = (link["note"] or "selffile").strip()[:40] or "selffile"
        name = security.clean_filename(name.replace(" ", "-") + ".zip") or "selffile.zip"
        headers = {"Content-Disposition": f'attachment; filename="{name}"',
                   "Cache-Control": "private, no-store"}
        stream = iter(()) if read_only else _zip_stream(
            [(f["name"], links.file_path(link["id"], f["idx"])) for f in files])
        return StreamingResponse(stream, media_type="application/zip", headers=headers)

    @app.get_head("/{share}/{filename}")
    def get_file(request, share, filename):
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
    def share_root(request, share):
        return RedirectResponse("/", status_code=303)

    async def not_found(request, exc):
        return Response("Not found", status_code=404, media_type="text/plain")

    app.add_exception_handler(404, not_found)
    return app


PREVIEW_MAX = 25 * 1024 * 1024  # groessere Bilder nur als Download
PACK_STARTS = 3  # so oft darf eine Freischaltung einen gepackten Download neu beginnen
PREVIEW_VIEWS = 3  # so oft darf ein Bild pro Freischaltung als Vorschau geladen werden
_PREVIEW_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp",
                  ".gif": "image/gif", ".avif": "image/avif"}


def _preview_type(name: str):
    return _PREVIEW_TYPES.get(os.path.splitext(name)[1].lower())


def _small_int(value: str, digits: int = 6):
    """Nur ASCII-Ziffern, kurz - sonst None (kein int()-Absturz bei "²" o. ae.)."""
    if value and value.isascii() and value.isdigit() and len(value) <= digits:
        return int(value)
    return None


def _range_len(header: str, size: int):
    """Laenge einer einzelnen Byte-Spanne 'bytes=a-b' / 'bytes=a-' / 'bytes=-n'.
    Mehrere Spannen werden abgelehnt (None)."""
    h = header.strip().lower()
    if not h.startswith("bytes=") or "," in h:
        return None
    a, _, b = h[6:].strip().partition("-")
    try:
        if a == "":
            n = int(b)
            return min(n, size) if n > 0 else None
        start = int(a)
        end = int(b) if b else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size or end < start:
        return None
    return min(end, size - 1) - start + 1


class MeteredFileResponse(FileResponse):
    """Zaehlt die wirklich gesendeten Bytes auf die Freischaltung.

    Gezaehlt wird, was rausgeht, nicht was angefragt wurde: Wer bei 20 von
    200 GB abbricht, hat 20 GB verbraucht und darf den Rest in Ruhe holen. In
    Schritten vorab reservieren haelt die Obergrenze auch bei parallelen
    Abrufen ein, ohne fuer jeden Block in die Datenbank zu schreiben."""
    chunk_size = 256 * 1024
    STEP = 16 * 1024 * 1024
    meter: tuple[str, int, int]

    async def __call__(self, scope, receive, send):
        nonce, idx, cap = self.meter
        held = 0

        async def metered(message):
            nonlocal held
            n = len(message.get("body", b""))
            if n > held:
                need = n - held
                for want in (max(self.STEP, need), need):
                    if await run_in_threadpool(db.grant_add_served, nonce, idx, want, cap):
                        held += want
                        break
                else:
                    raise RuntimeError("Teilen-Link: Obergrenze der Freischaltung erreicht")
            await send(message)
            held -= n

        try:
            await super().__call__(scope, receive, metered)
        finally:
            if held:
                db.grant_refund(nonce, idx, held)


class _Sink:
    """Puffer fuer zipfile beim Streamen (kein Zwischenspeichern auf Platte)."""

    def __init__(self):
        self.parts: list[bytes] = []
        self.pos = 0

    def write(self, b):
        self.parts.append(bytes(b))
        self.pos += len(b)
        return len(b)

    def tell(self):
        return self.pos

    def flush(self):
        pass

    def take(self) -> bytes:
        out = b"".join(self.parts)
        self.parts.clear()
        return out


def _zip_stream(entries):
    """ZIP ohne Kompression (spart CPU, Fotos/Videos sind eh komprimiert)."""
    sink = _Sink()
    with zipfile.ZipFile(sink, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
        used = set()
        for name, path in entries:
            # Kaputt kodierte Dateinamen duerfen den Download nicht abbrechen.
            name = name.encode("utf-8", "replace").decode("utf-8")
            base, ext = os.path.splitext(name)
            n = 1
            while name in used:
                n += 1
                name = f"{base} ({n}){ext}"
            used.add(name)
            with open(path, "rb") as src, zf.open(name, "w", force_zip64=True) as dst:
                while chunk := src.read(1024 * 1024):
                    dst.write(chunk)
                    data = sink.take()
                    if data:
                        yield data
            data = sink.take()
            if data:
                yield data
    yield sink.take()

"""Gemeinsames fuer beide Seiten: Templates, Sprache, Sicherheits-Kopfzeilen."""
import os
import re
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

from . import config, i18n, security

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(HERE, "static")
templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))

# Kein Inline-Skript, keine fremden Quellen. Schriften liegen lokal.
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        resp = await call_next(request)
        h = resp.headers
        h.setdefault("Content-Security-Policy", CSP)
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if "cache-control" not in h:
            h["Cache-Control"] = "no-store"
        if "server" in h:
            del h["server"]
        return resp


SMALL_BODY = 64 * 1024


class _TooLarge(Exception):
    pass


class BodyLimit:
    """Reine ASGI-Bremse: Anfragekoerper ueber dem Limit werden mit 413
    abgewiesen - schon anhand von Content-Length und zusaetzlich beim
    Mitzaehlen der tatsaechlich empfangenen Bytes (auch ohne Laengenangabe).
    Ohne Login kann so niemand Speicher oder Platte vollschreiben."""

    def __init__(self, app, big_paths: str | None = None, big_limit_mb=None):
        # Zu grosse Uploads in der Verwaltung: zurueck zur Seite mit Hinweis
        # statt einer nackten Fehlerseite.
        self.app = app
        self.big_re = re.compile(big_paths) if big_paths else None
        self.big_limit_mb = big_limit_mb  # Zahl oder Funktion (Einstellung zur Laufzeit)

    def _limit(self, path: str) -> int:
        if self.big_re and self.big_re.fullmatch(path):
            mb = self.big_limit_mb() if callable(self.big_limit_mb) else (self.big_limit_mb or 0)
            return mb * 1024 * 1024 + 1_000_000
        return SMALL_BODY

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        limit = self._limit(path)
        back = _upload_back(path) if (self.big_re and self.big_re.fullmatch(path)) else None
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        return await (_redirect(send, back) if back else _reject(send))
                except ValueError:
                    return await _reject(send, 400)
        seen = 0
        started = False

        async def counting_receive():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except Exception as exc:  # noqa: BLE001 - nur _TooLarge abfangen, Rest weiterreichen
            # Middleware-Schichten koennen die Ausnahme in eine ExceptionGroup packen.
            if not _contains_too_large(exc):
                raise
            if not started:
                await (_redirect(send, back) if back else _reject(send))


def _contains_too_large(exc: BaseException) -> bool:
    if isinstance(exc, _TooLarge):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_contains_too_large(e) for e in exc.exceptions)
    cause = exc.__cause__ or exc.__context__
    return isinstance(cause, _TooLarge)


def _upload_back(path: str) -> str:
    base = path[:-len("/upload")] if path.endswith("/upload") else path
    return base + "?msg=adm.err_too_big"


async def _redirect(send, location: str):
    await send({"type": "http.response.start", "status": 303,
                "headers": [(b"location", location.encode()), (b"content-length", b"0"),
                            (b"x-content-type-options", b"nosniff"), (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": b""})


async def _reject(send, status: int = 413):
    body = b"Request too large" if status == 413 else b"Bad request"
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode()),
                            (b"x-content-type-options", b"nosniff"), (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})


def harden(app, big_paths: str | None = None, big_limit_mb=None) -> None:
    """Gemeinsame Schutzschicht fuer beide Seiten."""
    from . import security

    app.add_middleware(SecurityHeaders)
    app.add_middleware(BodyLimit, big_paths=big_paths, big_limit_mb=big_limit_mb)

    async def _busy(request, exc):
        return PlainTextResponse("Busy - try again", status_code=429, headers={"Retry-After": "5"})

    app.add_exception_handler(security.Busy, _busy)


def lang_redirect(request: Request):
    """Sprache umstellen (Cookie) und zurueck zur Seite."""
    nxt = request.query_params.get("next", "/")
    target = nxt if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt else "/"
    resp = RedirectResponse(target, status_code=303)
    lang = request.query_params.get("l", "")
    if lang in i18n.LANGS:
        resp.set_cookie("lang", lang, max_age=365 * 24 * 3600, samesite="lax", httponly=True)
    return resp


def lang_of(request: Request) -> str:
    return i18n.pick_lang(request.cookies.get("lang"), request.headers.get("accept-language"))


def ip_of(request: Request) -> str:
    peer = request.client.host if request.client else None
    return security.client_ip(peer, request.headers.get("x-forwarded-for"))


def render(request: Request, name: str, ctx: dict | None = None, status: int = 200) -> HTMLResponse:
    lang = lang_of(request)
    data = {
        "request": request,
        "t": i18n.translator(lang),
        "lang": lang,
        "langs": [(c, i18n.LANG_NAMES[c]) for c in i18n.LANGS],
        "app_name": config.APP_NAME,
        "version": config.VERSION,
        "fmt_size": fmt_size,
        "fmt_time": fmt_time,
        "forever": 253402300799,
    }
    data.update(ctx or {})
    return templates.TemplateResponse(request, name, data, status_code=status)


def fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _tz():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(config.TIMEZONE)
    except Exception:  # unbekannte Zone -> UTC statt Absturz
        return None


def fmt_time(ts: int | float | None) -> str:
    if not ts:
        return ""
    import datetime as _dt
    tz = _tz()
    d = _dt.datetime.fromtimestamp(ts, tz) if tz else _dt.datetime.fromtimestamp(ts, _dt.timezone.utc)
    return d.strftime("%d.%m.%Y %H:%M")


def list_files(share_name: str) -> list[dict]:
    d = security.share_dir(share_name)
    out = []
    if not os.path.isdir(d):
        return out
    for name in sorted(os.listdir(d), key=str.lower):
        if security.clean_filename(name) != name:
            continue  # halbfertige Uploads (.part) und Fremdes nicht zeigen
        p = os.path.join(d, name)
        if os.path.isfile(p):
            st = os.stat(p)
            out.append({"name": name, "size": st.st_size, "mtime": st.st_mtime})
    return out

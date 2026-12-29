"""Pruefdienst fuer einen vorgeschalteten Reverse-Proxy (Forward-Auth).

Der Proxy fragt vor jeder Anfrage GET /_gate und schickt die Anfrage des
Besuchers in X-Forwarded-Method / X-Forwarded-Uri / X-Forwarded-For mit.
204 = durchlassen, 403 = abweisen (was der Proxy dann daraus macht, z. B. eine
Fehlerseite oder einen Koeder, entscheidet der Proxy). Beantwortet wird nur ein
in TRUSTED_PROXIES eintragener Proxy - dessen Forwarded-Header gelten dann als
echt, jeder andere Absender erhaelt kein Ergebnis.

Durch geht von aussen nur, was SelfFile oeffentlich wirklich braucht:
- Teilen-Links /s/<token>..., wenn es den Link gibt,
- Abrufe von SelfStore-Geraeten /<ordner>/<datei> mit Basic-Anmeldung eines
  SelfStore-Nutzers (ob das Passwort stimmt, prueft SelfFile danach selbst -
  so landet ein Geraet mit altem Schluessel nicht im Koeder),
- Bilder/CSS der Link-Seite, Sprachwahl, robots.txt, Health.
Alles andere (Startseite, Browser-Anmeldung, falsche Links ...) nur aus dem
Heimnetz/VPN.
"""
import ipaddress
import re
from urllib.parse import unquote, urlsplit

from . import db, security

_TOKEN = r"[A-Za-z0-9_-]{1,64}"
_LINK_PATHS = (
    (re.compile(rf"^/s/({_TOKEN})$"), {"GET", "HEAD", "POST"}),
    (re.compile(rf"^/s/({_TOKEN})/(?:f|p)/\d{{1,3}}$"), {"GET", "HEAD"}),
    (re.compile(rf"^/s/({_TOKEN})/zip$"), {"GET", "HEAD"}),
)
_FILE_PATH = re.compile(r"^/([^/]+)/([^/]+)$")
_STATIC_PATH = re.compile(r"^/_static/[A-Za-z0-9._/-]+$")
_ALWAYS = {"/robots.txt", "/_health", "/_lang"}
_READ = {"GET", "HEAD"}


def _ip(value: str | None):
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip


def is_home(value: str | None) -> bool:
    """Heimnetz/VPN: private Adresse, Loopback oder Link-Local."""
    ip = _ip(value)
    return bool(ip and (ip.is_private or ip.is_loopback or ip.is_link_local))


def visitor_of(peer: str | None, forwarded_for: str | None, real_ip: str | None) -> str | None:
    """Echter Besucher laut Proxy. Forwarded-Header nur von eingetragenen
    Proxys (TRUSTED_PROXIES, wie security.client_ip) glauben - bei jedem
    anderen Absender fail-closed: None, das Gate antwortet nicht."""
    if not security.from_trusted_proxy(peer):
        return None
    ip = _ip(real_ip)
    if ip:
        return str(ip)
    ip = _ip((forwarded_for or "").rsplit(",", 1)[-1])
    if ip:
        return str(ip)
    return None


def _clean_path(uri: str) -> str | None:
    path = unquote(urlsplit(uri or "").path)
    if (not path.startswith("/") or "//" in path or "\\" in path or "\x00" in path
            or any(seg in (".", "..") for seg in path.split("/"))):
        return None
    return path


def _store_user(auth_header: str | None) -> bool:
    creds = security.parse_basic(auth_header)
    if not creds:
        return False
    user = db.get_user_by_name(creds[0])
    return bool(user and user["kind"] == "store")


def allowed(method: str, uri: str, visitor: str | None, auth_header: str | None) -> bool:
    if visitor and is_home(visitor):
        return True
    method = (method or "").upper()
    path = _clean_path(uri)
    if path is None:
        return False
    if method == "OPTIONS":
        # Preflight nur fuer oeffentlich lesbare Pfade (Assets, vorhandene
        # Link-Seiten); geschuetzte Pfade und Dateizugriff mit Anmeldung
        # bleiben gesperrt - ein Preflight traegt keine Anmeldung.
        if path in _ALWAYS or _STATIC_PATH.match(path):
            return True
        for rx, _methods in _LINK_PATHS:
            m = rx.match(path)
            if m:
                return db.get_link_by_token(m.group(1)) is not None
        return False
    if path in _ALWAYS or _STATIC_PATH.match(path):
        return method in _READ
    for rx, methods in _LINK_PATHS:
        m = rx.match(path)
        if m:
            return method in methods and db.get_link_by_token(m.group(1)) is not None
    if path.startswith(("/_", "/s/")):
        return False
    m = _FILE_PATH.match(path)
    if m and method in _READ and db.SHARE_RE.match(m.group(1)):
        return _store_user(auth_header)
    return False

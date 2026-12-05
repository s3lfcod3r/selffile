"""Passwoerter, Sitzungen, Schutz gegen Passwort-Raten, sichere Dateipfade."""
import base64
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import threading
import time
from collections import deque

from . import config

_PBKDF2_ITER = 240_000
SESSION_MAX_AGE = 7 * 24 * 3600        # Freunde im Browser
# Verwaltung (nur Heimnetz/VPN): angemeldet bleiben. Die Sitzung verlaengert
# sich bei jedem Besuch; Abmelden, Passwort- oder 2FA-Wechsel beenden sie sofort.
ADMIN_SESSION_MAX_AGE = 365 * 24 * 3600
ADMIN_SESSION_RENEW = 24 * 3600        # hoechstens einmal am Tag neu ausstellen

# --- Passwoerter -----------------------------------------------------------

def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITER)
    return f"pbkdf2_sha256${_PBKDF2_ITER}${_b64(salt)}${_b64(dk)}"


def hash_device_secret(secret: str) -> str:
    """Geraete-Passwoerter sind ~80 Bit Zufall (nie von Menschen gewaehlt):
    dafuer reicht ein gesalzener SHA-256. Vorteil: Pruefen kostet fast nichts,
    so verraet die Antwortzeit nicht, wie viele Geraete ein Name hat, und
    Rateversuche belasten das Board nicht mehrfach."""
    salt = os.urandom(16)
    dk = hashlib.sha256(salt + secret.encode("utf-8")).digest()
    return f"sha256s${_b64(salt)}${_b64(dk)}"


def is_fast_hash(encoded: str) -> bool:
    return encoded.startswith("sha256s$")


def verify_password(password: str, encoded: str) -> bool:
    if is_fast_hash(encoded):
        try:
            _, salt_b64, hash_b64 = encoded.split("$")
            dk = hashlib.sha256(_unb64(salt_b64) + password.encode("utf-8")).digest()
            return hmac.compare_digest(dk, _unb64(hash_b64))
        except (ValueError, TypeError):
            return False
    try:
        algo, iters, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _unb64(salt_b64), int(iters))
        return hmac.compare_digest(dk, _unb64(hash_b64))
    except (ValueError, TypeError):
        return False


# Gleiche Rechenzeit auch bei unbekanntem Namen, damit man an der Antwortzeit
# nicht ablesen kann, welche Namen es gibt.
_DUMMY_HASH = hash_password(secrets.token_hex(8))


def burn_time(password: str) -> None:
    verify_password(password, _DUMMY_HASH)


def generate_password() -> str:
    """Gut abtippbar (auch mit TV-Fernbedienung): 4 Gruppen a 4 Zeichen,
    ohne leicht verwechselbare Zeichen. ~80 Bit Zufall."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


MIN_PASSWORD_LEN = 12

# Konto-"Passwort" fuer SelfStore-Nutzer: kein gueltiger Hash -> nie anmeldbar.
NO_LOGIN = "!no-login"


def generate_device_secret() -> str:
    """256 Bit Zufall (43 Zeichen) - praktisch unknackbar. Niemand sieht oder
    tippt es: SelfFile erzeugt es, die SelfStore-App speichert es verschluesselt."""
    return secrets.token_urlsafe(32)


# --- Sitzungen (signierte Cookies) -----------------------------------------

_secret: bytes | None = None


_secret_lock = threading.Lock()


def _get_secret() -> bytes:
    """Schluessel fuer Sitzungen. Wird atomar angelegt (erst Hilfsdatei, dann
    umbenennen), damit nie ein halb geschriebener/leerer Schluessel gilt."""
    global _secret
    if _secret is None:
        with _secret_lock:
            if _secret is None:
                os.makedirs(config.DATA_DIR, exist_ok=True)
                if not os.path.exists(config.SECRET_PATH):
                    tmp = f"{config.SECRET_PATH}.{os.getpid()}.tmp"
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        f.write(secrets.token_bytes(32))
                        f.flush()
                        os.fsync(f.fileno())
                    try:
                        os.link(tmp, config.SECRET_PATH)  # scheitert, falls schon da
                    except FileExistsError:
                        pass
                    finally:
                        os.remove(tmp)
                with open(config.SECRET_PATH, "rb") as f:
                    key = f.read()
                if len(key) != 32:
                    raise RuntimeError("secret.key ist beschaedigt (erwartet 32 Byte)")
                _secret = key
    return _secret


def _seal_key() -> bytes:
    return hmac.new(_get_secret(), b"selffile-seal-v1", hashlib.sha256).digest()


def seal(text: str) -> str:
    """Kurzen Text verschluesselt ablegen (AES-256-GCM, Schluessel aus
    secret.key). Fuer Link-Passwoerter, die die Verwaltung spaeter noch einmal
    anzeigen soll - in der Datenbank steht so kein Klartext."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = os.urandom(12)
    return _b64(iv + AESGCM(_seal_key()).encrypt(iv, text.encode("utf-8"), b"link-pw"))


def unseal(blob: str | None) -> str | None:
    if not blob:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw = _unb64(blob)
        return AESGCM(_seal_key()).decrypt(raw[:12], raw[12:], b"link-pw").decode("utf-8")
    except Exception:
        return None


def init_secret() -> None:
    _get_secret()


def reset_for_tests() -> None:
    global _secret
    _secret = None
    _fails.clear()
    _locked_until.clear()
    _basic_cache.clear()


def _pw_tag(pw_hash: str) -> str:
    # Wechselt das Passwort, werden alle alten Sitzungen ungueltig.
    return hashlib.sha256(pw_hash.encode()).hexdigest()[:16]


def make_session(kind: str, subject_id: int, pw_hash: str, max_age: int = SESSION_MAX_AGE) -> str:
    exp = int(time.time()) + max_age
    body = f"{kind}:{subject_id}:{exp}:{_pw_tag(pw_hash)}"
    sig = hmac.new(_get_secret(), body.encode(), hashlib.sha256).digest()
    return _b64(body.encode()) + "." + _b64(sig)


def session_expiry(token: str | None) -> int | None:
    """Ablaufzeitpunkt eines (gueltig signierten) Tokens, sonst None."""
    if not token or "." not in token:
        return None
    try:
        body = _unb64(token.split(".", 1)[0]).decode()
        return int(body.split(":")[2])
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


def read_session(token: str | None, kind: str) -> tuple[int, str] | None:
    """Liefert (id, pw_tag) oder None. Der Aufrufer prueft pw_tag gegen den
    aktuellen Hash, damit Passwortwechsel/Sperren sofort greifen."""
    if not token or "." not in token:
        return None
    try:
        body_b64, sig_b64 = token.split(".", 1)
        body = _unb64(body_b64)
        expected = hmac.new(_get_secret(), body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(sig_b64)):
            return None
        k, sid, exp, tag = body.decode().split(":")
        if k != kind or int(exp) < time.time():
            return None
        return int(sid), tag
    except (ValueError, TypeError, UnicodeDecodeError):
        return None


def session_matches(tag: str, pw_hash: str) -> bool:
    return hmac.compare_digest(tag, _pw_tag(pw_hash))


def csrf_token(session_token: str) -> str:
    return _b64(hmac.new(_get_secret(), b"csrf:" + session_token.encode(), hashlib.sha256).digest())


def csrf_ok(session_token: str | None, sent: str | None) -> bool:
    if not session_token or not sent:
        return False
    return hmac.compare_digest(csrf_token(session_token), sent)


# --- Schutz gegen Passwort-Raten -------------------------------------------

_fails: dict[str, deque] = {}
_locked_until: dict[str, float] = {}
_fail_lock = threading.Lock()


_log = logging.getLogger("selffile")
_warned_no_xff = False


def client_ip(peer: str | None, forwarded_for: str | None) -> str:
    """Echte Absenderadresse. X-Forwarded-For nur glauben, wenn die Anfrage
    vom eingetragenen Proxy kommt - sonst koennte sich jeder eine Adresse
    ausdenken und die Sperre umgehen."""
    global _warned_no_xff
    peer = peer or "?"
    if config.TRUSTED_PROXIES and from_trusted_proxy(peer):
        try:
            # Letzter Eintrag = vom Proxy selbst angehaengt.
            last = (forwarded_for or "").split(",")[-1].strip()
            ipaddress.ip_address(last)
            return last
        except ValueError:
            if not _warned_no_xff:
                _warned_no_xff = True
                _log.warning("Anfrage vom Proxy %s ohne gueltiges X-Forwarded-For - "
                             "alle Anfragen zaehlen dann auf den Proxy.", peer)
    return peer


def from_trusted_proxy(peer: str | None) -> bool:
    try:
        pip = ipaddress.ip_address(peer or "")
    except ValueError:
        return False
    return any(pip in net for net in config.TRUSTED_PROXIES)


def limit_key(ip: str) -> str:
    """IPv6-Adressen pro /64 zaehlen: ein Anschluss hat Milliarden davon."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def is_locked(ip: str) -> bool:
    key = limit_key(ip)
    with _fail_lock:
        until = _locked_until.get(key)
        if until and until > time.time():
            return True
        _locked_until.pop(key, None)
        return False


def try_attempt(ip: str) -> bool:
    """Versuch VOR dem Pruefen verbuchen (atomar). So koennen viele
    gleichzeitige Anfragen die Sperre nicht ueberholen. False = gesperrt.
    Nach Erfolg refund() aufrufen, damit Erfolge nicht mitzaehlen."""
    if is_locked(ip):
        return False
    note_failure(ip)
    return True


def refund(ip: str) -> None:
    key = limit_key(ip)
    with _fail_lock:
        dq = _fails.get(key)
        if dq:
            dq.pop()


def note_failure(ip: str) -> None:
    """Fehlversuch merken. Ein spaeterer Erfolg setzt den Zaehler bewusst NICHT
    zurueck - sonst koennte ein Freund mit eigenem Zugang abwechselnd raten
    und sich korrekt anmelden und so die Sperre nie ausloesen."""
    key = limit_key(ip)
    now = time.time()
    window = config.FAIL_WINDOW_MINUTES * 60
    with _fail_lock:
        dq = _fails.setdefault(key, deque())
        dq.append(now)
        while dq and dq[0] < now - window:
            dq.popleft()
        if len(dq) >= config.FAIL_LIMIT:
            _locked_until[key] = now + config.LOCK_MINUTES * 60
            dq.clear()
            _log.warning("Gesperrt fuer %s Min nach %s Fehlversuchen: %s",
                         config.LOCK_MINUTES, config.FAIL_LIMIT, key)
        if len(_fails) > 5000 or len(_locked_until) > 5000:
            _evict(now, window)


def _evict(now: float, window: float) -> None:
    for k in [k for k, v in _fails.items() if not v or v[-1] < now - window]:
        _fails.pop(k, None)
    for k in [k for k, v in _locked_until.items() if v < now]:
        _locked_until.pop(k, None)
    # Notbremse bei sehr vielen gleichzeitig ratenden Adressen.
    while len(_fails) > 5000:
        _fails.pop(next(iter(_fails)))


# Hoechstens 2 Passwort-Pruefungen fuer Unbekannte gleichzeitig: PBKDF2 kostet
# auf dem kleinen Board spuerbar CPU, viele parallele Rateversuche (z. B. von
# vielen Adressen aus) sollen die Auslieferung nicht lahmlegen.
_pbkdf2_gate = threading.BoundedSemaphore(2)
_GATE_WAIT = 3.0


class Busy(Exception):
    """Zu viele Passwortpruefungen gleichzeitig - Anfrage mit 429 abweisen,
    statt Threads zu blockieren, die sonst Downloads ausliefern wuerden."""


def _gated(fn, *args):
    if not _pbkdf2_gate.acquire(timeout=_GATE_WAIT):
        raise Busy()
    try:
        return fn(*args)
    finally:
        _pbkdf2_gate.release()


def verify_password_limited(password: str, encoded: str) -> bool:
    if is_fast_hash(encoded):
        return verify_password(password, encoded)
    return _gated(verify_password, password, encoded)


def burn_time_limited(password: str) -> None:
    _gated(burn_time, password)


def hash_password_limited(password: str) -> str:
    return _gated(hash_password, password)


# --- Basic-Auth-Zwischenspeicher -------------------------------------------
# SelfStore schickt den Login bei JEDER Anfrage mit (Katalog, Icon, APK).
# PBKDF2 pro Anfrage waere auf dem kleinen Board unnoetig teuer, darum wird
# ein bereits geprueftes Paar 5 Minuten gemerkt (nur als Hash im Speicher).

_basic_cache: dict[str, tuple[int, str, float]] = {}
_BASIC_TTL = 300


def basic_cache_get(header: str) -> tuple[int, str] | None:
    key = hashlib.sha256(header.encode()).hexdigest()
    hit = _basic_cache.get(key)
    if hit and hit[2] > time.time():
        return hit[0], hit[1]
    _basic_cache.pop(key, None)
    return None


def basic_cache_put(header: str, user_id: int, pw_hash: str) -> None:
    if len(_basic_cache) > 1000:
        _basic_cache.clear()
    key = hashlib.sha256(header.encode()).hexdigest()
    _basic_cache[key] = (user_id, pw_hash, time.time() + _BASIC_TTL)


def basic_cache_clear() -> None:
    _basic_cache.clear()


def parse_basic(header: str | None) -> tuple[str, str] | None:
    if not header or not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if ":" not in raw:
        return None
    user, pw = raw.split(":", 1)
    return user, pw


# --- Dateinamen und Pfade --------------------------------------------------

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ ()+-]{0,199}$")


def clean_filename(name: str | None) -> str | None:
    """Nur einfache Dateinamen, keine Ordner, keine versteckten Dateien."""
    if not name:
        return None
    name = name.replace("\\", "/").split("/")[-1].strip()
    if not _SAFE_NAME.match(name) or ".." in name:
        return None
    return name


def share_dir(share_name: str) -> str:
    return os.path.join(config.FILES_DIR, share_name)


def file_path(share_name: str, filename: str) -> str | None:
    """Pfad innerhalb des Ordners oder None. Doppelt abgesichert: Namensregel
    UND Pruefung, dass der aufgeloeste Pfad wirklich im Ordner liegt."""
    clean = clean_filename(filename)
    if clean is None or clean != filename:
        return None
    base = os.path.realpath(share_dir(share_name))
    path = os.path.realpath(os.path.join(base, clean))
    if os.path.dirname(path) != base:
        return None
    return path

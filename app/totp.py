"""2-Wege-Anmeldung (TOTP, RFC 6238) fuer die Verwaltung.

Kompatibel mit jeder Authenticator-App (SelfAuthenticator, Aegis, Google/
Microsoft Authenticator): SHA1, 6 Ziffern, 30 Sekunden.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


STEP = 30
DIGITS = 6
WINDOW = 1  # +-1 Schritt Toleranz fuer schiefe Uhren


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _code_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** DIGITS)).zfill(DIGITS)


def verify(secret: str, code: str, last_counter: int, now: float | None = None) -> int | None:
    """Liefert den benutzten Zeitschritt oder None. Ein Code, dessen Schritt
    nicht NACH dem zuletzt benutzten liegt, wird abgelehnt (kein zweites
    Verwenden desselben Codes)."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    current = int((now if now is not None else time.time()) // STEP)
    for counter in range(current - WINDOW, current + WINDOW + 1):
        if counter <= last_counter:
            continue
        if hmac.compare_digest(_code_at(secret, counter), code):
            return counter
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "SelfFile") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}"
            f"?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}")


def qr_svg_data_uri(uri: str) -> str:
    """QR-Code als data:-URI (CSP erlaubt img-src data:). Wird lokal erzeugt -
    das Geheimnis geht an keinen fremden Dienst."""
    import segno  # erst bei Bedarf laden
    return segno.make(uri, error="m").svg_data_uri(scale=6, dark="#080c11", light="#ffffff", border=2)


# --- Notfall-Codes -----------------------------------------------------------

def new_recovery_codes(n: int = 8) -> list[str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return ["".join(secrets.choice(alphabet) for _ in range(5)) + "-" +
            "".join(secrets.choice(alphabet) for _ in range(5)) for _ in range(n)]


def hash_recovery(code: str) -> str:
    # Notfall-Codes sind ~50 Bit zufaellig: ein schneller Hash reicht.
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()

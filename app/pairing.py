"""Geraet per Code verbinden (SelfStore-Web-Kopplung).

Ablauf:
  1. Der Freund tippt in SelfStore "Quellen -> Per Web hinzufuegen". Das Geraet
     zeigt einen Code SLOT-SCHLUESSEL und fragt den Pairing-Dienst regelmaessig ab.
  2. Der Freund sagt dir den Code. Du gibst ihn in der Verwaltung ein.
  3. SelfFile legt fuer dieses Geraet ein eigenes Zufallspasswort an, verschluesselt
     {url, user, pw, label} mit dem SCHLUESSEL-Teil (AES-256-GCM, Schluessel per
     PBKDF2-HMAC-SHA256, Salt = SLOT) und legt nur den Geheimtext beim
     Pairing-Dienst ab. Der Dienst sieht den SCHLUESSEL-Teil nie.
  4. Das Geraet holt den Geheimtext ab, entschluesselt ihn und fragt den Freund
     "Hinzufuegen?". Das Passwort sieht niemand - weder du noch der Freund.

Muss zu PairCrypto.kt (SelfStore-App) und pair/pair.js passen.
"""
import base64
import json
import os
import re
import urllib.error
import urllib.request

from . import config

PBKDF2_ITERATIONS = 200_000
CODE_RE = re.compile(r"^([A-Z0-9]{6,10})-([A-Z0-9]{4,12})$")
# Platzhalter wie in pair.js: aeltere Dienst-Versionen erwarteten diese Felder.
_PLACEHOLDER_URL = "https://pairing.invalid/verschluesselt"


class PairError(Exception):
    pass


def split_code(raw: str) -> tuple[str, str] | None:
    cleaned = re.sub(r"\s+", "", (raw or "")).upper()
    m = CODE_RE.match(cleaned)
    return (m.group(1), m.group(2)) if m else None


def _crypto():
    # Erst bei Bedarf laden: cryptography kostet ~6 MB RAM.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    return AESGCM, SHA256, PBKDF2HMAC


def encrypt(slot: str, secret: str, payload: dict) -> str:
    AESGCM, SHA256, PBKDF2HMAC = _crypto()
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=32, salt=slot.encode("utf-8"),
                     iterations=PBKDF2_ITERATIONS)
    key = kdf.derive(secret.encode("utf-8"))
    iv = os.urandom(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(payload, ensure_ascii=False).encode("utf-8"), None)
    return base64.b64encode(iv + ct).decode("ascii")


def decrypt(slot: str, secret: str, enc: str) -> dict:
    """Nur fuer Tests: Gegenstueck zu PairCrypto.decrypt in der App."""
    AESGCM, SHA256, PBKDF2HMAC = _crypto()
    raw = base64.b64decode(enc)
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=32, salt=slot.encode("utf-8"),
                     iterations=PBKDF2_ITERATIONS)
    key = kdf.derive(secret.encode("utf-8"))
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], None))


def send(slot: str, secret: str, payload: dict) -> None:
    """Geheimtext beim Pairing-Dienst ablegen. Wirft PairError bei Problemen."""
    endpoint = config.PAIR_ENDPOINT
    if not endpoint.startswith("https://"):
        raise PairError("endpoint")
    body = json.dumps({
        "code": slot,
        "enc": encrypt(slot, secret, payload),
        "url": _PLACEHOLDER_URL, "user": "-", "pw": "-", "label": "",
    }).encode("utf-8")
    req = urllib.request.Request(endpoint.rstrip("/") + "/pair", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "SelfFile"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if not 200 <= resp.status < 300:
                raise PairError(f"status {resp.status}")
    except urllib.error.HTTPError as e:
        raise PairError(f"status {e.code}") from e
    except PairError:
        raise
    except Exception as e:  # Netz, TLS, kaputte Antwort: alles als Fehlschlag melden
        raise PairError("network") from e

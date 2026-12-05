"""Teilen-Links: eine Datei mit Link + Passwort weitergeben, mit Ablaufzeit und
Download-Grenze. Danach wird die Datei automatisch geloescht.

- Link-Kennung: 128 Bit Zufall (nicht zu erraten), steht in der Adresse.
- Passwort: von SelfFile erzeugt (~80 Bit), nur als gesalzener Hash gespeichert
  und nur beim Erstellen einmal angezeigt.
- Dateien liegen getrennt von den Freunde-Ordnern unter /data/links/<id>/.
"""
import os
import secrets
import shutil
import threading
import time

from . import config, db, security

VALIDITY = {"1h": 3600, "1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
MAX_DL = {"1": 1, "5": 5, "0": 0}  # 0 = unbegrenzt bis zum Ablauf
LINK_FAIL_LIMIT = 20  # so viele falsche Passwoerter, dann ist der Link verbrannt
GRANT_MAX_AGE = 60 * 60     # eine Freischaltung erlaubt 1 Stunde lang Fortsetzen
DONE_GRACE = 60 * 60        # aufgebrauchter Link: Datei erst nach 1 Stunde loeschen (laufender Download)
UPLOAD_GRACE = 6 * 60 * 60  # Eintrag ohne Datei: so lange gilt er als "Upload laeuft noch"

_lock = threading.Lock()


def links_dir() -> str:
    return os.path.join(config.DATA_DIR, "links")


def link_dir(link_id: int) -> str:
    return os.path.join(links_dir(), str(int(link_id)))


def new_token() -> str:
    return secrets.token_urlsafe(16)


def file_of(link) -> str:
    return os.path.join(link_dir(link["id"]), "file")


def is_usable(link, now: float | None = None) -> bool:
    """Darf NEU freigeschaltet werden?"""
    now = now if now is not None else time.time()
    if link["expires_at"] <= now:
        return False
    if link["max_downloads"] and link["downloads"] >= link["max_downloads"]:
        return False
    if link["failures"] >= LINK_FAIL_LIMIT:
        return False
    return os.path.isfile(file_of(link))


def is_dead(link, now: float) -> bool:
    """Darf samt Datei geloescht werden? Mit Schonfrist, damit ein gerade
    laufender letzter Download oder ein laufender Upload nicht abreisst."""
    has_file = os.path.isfile(file_of(link))
    if not has_file:
        return link["created_at"] < now - UPLOAD_GRACE
    if link["expires_at"] <= now - 60:
        return True
    if link["failures"] >= LINK_FAIL_LIMIT:
        return True
    if link["max_downloads"] and link["downloads"] >= link["max_downloads"]:
        return link["last_claim_at"] < now - DONE_GRACE
    return False


def remove(link_id: int) -> None:
    db.delete_link(link_id)
    shutil.rmtree(link_dir(link_id), ignore_errors=True)


def cleanup(now: float | None = None) -> int:
    """Abgelaufene, aufgebrauchte oder verbrannte Links samt Datei loeschen.
    Raeumt auch verwaiste Ordner ohne Datenbank-Eintrag weg."""
    now = now if now is not None else time.time()
    removed = 0
    with _lock:
        known = set()
        for link in db.list_links():
            known.add(str(link["id"]))
            if is_dead(link, now):
                remove(link["id"])
                removed += 1
        db.prune_grants(GRANT_MAX_AGE)
        if os.path.isdir(links_dir()):
            for name in os.listdir(links_dir()):
                if name not in known:
                    shutil.rmtree(os.path.join(links_dir(), name), ignore_errors=True)
    return removed


def new_grant(link_id: int) -> str:
    nonce = secrets.token_urlsafe(16)
    db.create_grant(nonce, link_id)
    return nonce


def check_password(link, password: str) -> bool:
    return security.verify_password(password, link["pw_hash"])

"""Teilen-Links: eine Datei mit Link + Passwort weitergeben, mit Ablaufzeit und
Download-Grenze. Danach wird die Datei automatisch geloescht.

- Link-Kennung: 128 Bit Zufall (nicht zu erraten), steht in der Adresse.
- Passwort: von SelfFile erzeugt (~80 Bit), nur als gesalzener Hash gespeichert
  und nur beim Erstellen einmal angezeigt.
- Dateien liegen getrennt von den Freunde-Ordnern unter /data/links/<id>/.
- Oder der Link zeigt auf etwas, das schon auf dem Server liegt (links.src,
  server_files.py): dann verschwindet spaeter nur der Link, nie die Datei.
"""
import os
import secrets
import shutil
import threading
import time

from . import config, db, security, server_files

VALIDITY = {"1h": 3600, "1d": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "inf": None}
FOREVER = 253402300799  # 31.12.9999 - "dauerhaft, bis du ihn zurueckziehst"


def expires_for(valid_key: str, now: int) -> int:
    seconds = VALIDITY.get(valid_key, VALIDITY["7d"])
    return FOREVER if seconds is None else now + seconds
MAX_DL = {"1": 1, "5": 5, "0": 0}  # 0 = unbegrenzt bis zum Ablauf
# So viele falsche Passwoerter, dann ist der Link gesperrt. Die Dateien bleiben
# liegen: mit neuem Passwort in der Verwaltung laesst er sich wieder freigeben
# (sonst koennte jeder, der die Adresse kennt, die Datei loeschen lassen).
LINK_FAIL_LIMIT = 20
GRANT_MAX_AGE = 60 * 60     # eine Freischaltung erlaubt 1 Stunde lang Fortsetzen
RESUME_MAX_AGE = 7 * 86400  # fertige ZIP vom Server: Hunderte GB duerfen Tage dauern
DONE_GRACE = 60 * 60        # aufgebrauchter Link: Datei erst nach 1 Stunde loeschen (laufender Download)
UPLOAD_GRACE = 6 * 60 * 60  # Eintrag ohne Datei: so lange gilt er als "Upload laeuft noch"

_lock = threading.Lock()


def links_dir() -> str:
    return os.path.join(config.DATA_DIR, "links")


def link_dir(link_id: int) -> str:
    return os.path.join(links_dir(), str(int(link_id)))


def new_token() -> str:
    return secrets.token_urlsafe(16)


MAX_FILES = 20  # Dateien pro Teilen-Link


def file_path(link_id: int, idx: int) -> str:
    return os.path.join(link_dir(link_id), str(int(idx)))


def grant_age(link) -> int:
    """So lange (Sekunden) darf mit einer Freischaltung fortgesetzt werden."""
    return RESUME_MAX_AGE if link["src_kind"] == server_files.ZIP else GRANT_MAX_AGE


def source_path(link, idx: int) -> str | None:
    """Pfad der Datei zum Ausliefern - hochgeladen oder vom Server."""
    if link["src"]:
        return server_files.resolve(link["src"]) if idx == 0 else None
    return file_path(link["id"], idx)


def has_files(link) -> bool:
    if link["src"]:
        return source_path(link, 0) is not None
    return any(os.path.isfile(file_path(link["id"], f["idx"])) for f in db.link_files(link["id"]))


def migrate_single_files() -> None:
    """Links aus 0.4.x (eine Datei als <id>/file) ins neue Format bringen."""
    for link in db.list_links():
        old = os.path.join(link_dir(link["id"]), "file")
        if os.path.isfile(old) and not db.link_files(link["id"]):
            os.replace(old, file_path(link["id"], 0))
            db.add_link_file(link["id"], 0, link["filename"], os.path.getsize(file_path(link["id"], 0)))


def is_usable(link, now: float | None = None) -> bool:
    """Darf NEU freigeschaltet werden?"""
    now = now if now is not None else time.time()
    if link["expires_at"] <= now:
        return False
    if link["max_downloads"] and link["downloads"] >= link["max_downloads"]:
        return False
    if link["failures"] >= LINK_FAIL_LIMIT:
        return False
    return has_files(link)


def is_locked(link, now: float | None = None) -> bool:
    """Nur wegen zu vieler falscher Passwoerter gesperrt (sonst noch gueltig)?"""
    if link["failures"] < LINK_FAIL_LIMIT:
        return False
    return is_usable({**dict(link), "failures": 0}, now)


def is_dead(link, now: float) -> bool:
    """Darf samt Datei geloescht werden? Mit Schonfrist, damit ein gerade
    laufender letzter Download oder ein laufender Upload nicht abreisst."""
    # Server-Datei gerade nicht da (z. B. Platte aus)? Kein Grund, den Link zu loeschen.
    if not link["src"] and not has_files(link):
        return link["created_at"] < now - UPLOAD_GRACE
    if link["expires_at"] <= now - 60:
        return True
    if link["max_downloads"] and link["downloads"] >= link["max_downloads"]:
        return link["last_claim_at"] < now - max(DONE_GRACE, grant_age(link))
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
                db.log_event("link_expired", link["note"] or link["filename"])
                removed += 1
        db.prune_grants(GRANT_MAX_AGE, RESUME_MAX_AGE)
        if os.path.isdir(links_dir()):
            for name in os.listdir(links_dir()):
                full = os.path.join(links_dir(), name)
                # Nur alte Waisen loeschen - ein gerade entstehender Link (Upload
                # laeuft) hat seinen Ordner evtl. schon vor dem Datenbank-Eintrag.
                try:
                    young = os.path.getmtime(full) > now - UPLOAD_GRACE
                except OSError:
                    continue
                if name not in known and not young:
                    shutil.rmtree(full, ignore_errors=True)
    return removed


def new_grant(link_id: int) -> str:
    nonce = secrets.token_urlsafe(16)
    db.create_grant(nonce, link_id)
    return nonce


def check_password(link, password: str) -> bool:
    # Zufallspasswoerter: schneller Hash; eigene Passwoerter: PBKDF2 (begrenzt parallel).
    return security.verify_password_limited(password, link["pw_hash"])


def max_upload_mb() -> int:
    try:
        return max(1, int(db.get_setting("max_upload_mb", str(config.MAX_UPLOAD_MB))))
    except ValueError:
        return config.MAX_UPLOAD_MB


def default_valid() -> str:
    v = db.get_setting("link_valid", "7d")
    return v if v in VALIDITY else "7d"


def default_max() -> str:
    v = db.get_setting("link_max", "1")
    return v if v in MAX_DL else "1"

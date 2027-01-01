"""Dateien, die schon auf dem Server liegen, ohne Hochladen teilen.

SERVER_DIR wird nur lesend in den Container eingebunden. SelfFile schreibt,
verschiebt oder loescht dort nie etwas.

- Fertige ZIP-Datei: geht unveraendert raus (beliebig gross, fortsetzbar).
- Alles andere (Ordner, einzelne Datei): wird beim Herunterladen gepackt,
  deshalb nur bis PACK_LIMIT_MB - ein solcher Download ist nicht fortsetzbar.

Versteckte Eintraege (".name") und Verknuepfungen werden weder angezeigt noch
gepackt: eine Verknuepfung koennte aus dem freigegebenen Ordner hinausfuehren.
"""
import os
import zipfile

from . import config

ZIP = "zip"    # fertige ZIP, direkt ausliefern
PACK = "pack"  # beim Herunterladen packen
MAX_PACK_FILES = 10_000
MAX_LISTED = 1000


class ShareError(Exception):
    """Auswahl laesst sich nicht teilen; key = Textschluessel fuer die Meldung."""

    def __init__(self, key: str):
        super().__init__(key)
        self.key = key


def available() -> bool:
    return os.path.isdir(config.SERVER_DIR)


def pack_limit() -> int:
    return config.PACK_LIMIT_MB * 1024 * 1024


def resolve(rel: str) -> str | None:
    """Echter Pfad zu rel innerhalb von SERVER_DIR oder None. Verknuepfungen
    irgendwo im Pfad werden abgelehnt, nicht verfolgt."""
    if not available() or "\x00" in rel or "\\" in rel or rel.startswith("/") or len(rel) > 2000:
        return None
    parts = rel.split("/") if rel else []
    if any(not p or p.startswith(".") or ":" in p and os.name == "nt" for p in parts):
        return None
    base = os.path.realpath(config.SERVER_DIR)
    path = os.path.join(base, *parts)
    if os.path.realpath(path) != path or not os.path.exists(path):
        return None
    return path


def looks_like_zip(name: str) -> bool:
    return name.lower().endswith(".zip")


def _readable_name(name: str) -> bool:
    """Kaputt kodierte Namen lassen sich weder anzeigen noch speichern."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def list_dir(rel: str) -> list[dict] | None:
    """Inhalt eines Ordners: erst Ordner, dann Dateien. None = gibt es nicht."""
    path = resolve(rel)
    if not path or not os.path.isdir(path):
        return None
    out = []
    try:
        with os.scandir(path) as entries:
            for e in entries:
                if e.name.startswith(".") or "\\" in e.name or e.is_symlink() or not _readable_name(e.name):
                    continue
                is_dir = e.is_dir(follow_symlinks=False)
                if not is_dir and not e.is_file(follow_symlinks=False):
                    continue
                size = None if is_dir else e.stat(follow_symlinks=False).st_size
                direct = not is_dir and looks_like_zip(e.name)
                out.append({"name": e.name, "rel": f"{rel}/{e.name}" if rel else e.name, "is_dir": is_dir,
                            "size": size, "direct": direct,
                            "too_big": not is_dir and not direct and size > pack_limit()})
    except OSError:
        return None
    out.sort(key=lambda f: (not f["is_dir"], f["name"].lower()))
    return out[:MAX_LISTED]


def _raise(err: OSError):
    raise err


def safe_zip_name(name: str) -> str:
    """Unter Linux ist "\\" ein normales Zeichen, beim Entpacken unter Windows
    aber ein Ordner-Trenner: "..\\..\\x" koennte aus dem Zielordner fuehren."""
    return name.replace("\\", "_")


def pack_entries(path: str) -> list[tuple[str, str]]:
    """(Name im ZIP, Pfad) aller Dateien. Wirft ShareError, wenn die Auswahl
    leer, nicht lesbar oder zu gross zum Packen ist - lieber gar kein Link als
    ein ZIP, in dem still etwas fehlt."""
    if os.path.isfile(path):
        found = [(os.path.basename(path), path)]
    else:
        found = []
        parent = os.path.dirname(path)
        try:
            for root, dirs, files in os.walk(path, onerror=_raise):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".")
                                 and not os.path.islink(os.path.join(root, d)))
                for name in sorted(files):
                    full = os.path.join(root, name)
                    if name.startswith(".") or os.path.islink(full) or not os.path.isfile(full):
                        continue
                    found.append((os.path.relpath(full, parent).replace(os.sep, "/"), full))
                if len(found) > MAX_PACK_FILES:
                    raise ShareError("links.srv_too_big")
        except OSError:
            raise ShareError("links.srv_err_path") from None
    if not found:
        raise ShareError("links.srv_empty")
    found = [(safe_zip_name(name), full) for name, full in found]
    if not all(os.access(full, os.R_OK) for _n, full in found):
        raise ShareError("links.srv_err_path")
    if total_size(found) > pack_limit():
        raise ShareError("links.srv_too_big")
    return found


def total_size(entries: list[tuple[str, str]]) -> int:
    try:
        return sum(os.path.getsize(full) for _n, full in entries)
    except OSError:
        raise ShareError("links.srv_err_path") from None


def inspect(rel: str) -> tuple[str, str, int]:
    """(Art, Name des Downloads, Groesse) fuer eine Auswahl oder ShareError."""
    path = resolve(rel) if rel else None  # nie den ganzen Server-Ordner auf einmal
    if not path:
        raise ShareError("links.srv_err_path")
    name = os.path.basename(path)
    if os.path.isfile(path) and looks_like_zip(name):
        # Das Inhaltsverzeichnis einer ZIP steht am Ende: fehlt es, ist die
        # Datei kaputt oder wird gerade noch kopiert.
        if not os.access(path, os.R_OK):
            raise ShareError("links.srv_err_path")
        if not zipfile.is_zipfile(path):
            raise ShareError("links.srv_err_zip")
        return ZIP, name, os.path.getsize(path)
    size = total_size(pack_entries(path))
    stem = name if os.path.isdir(path) else os.path.splitext(name)[0]
    return PACK, f"{stem}.zip", size

"""SQLite-Speicher: Verwalter, Freunde (Logins), Ordner und wer was sehen darf."""
import os
import re
import sqlite3
import threading
import time

from . import config

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS admin (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  username TEXT NOT NULL,
  pw_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_seen INTEGER,
  kind TEXT NOT NULL DEFAULT 'friend'
);
-- Jedes per Code verbundene Geraet bekommt ein eigenes Passwort. So laesst
-- sich ein einzelnes Geraet entfernen, ohne die anderen des Freundes zu stoeren.
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  pw_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER
);
-- Teilen-Links (Datei + Link + Passwort, mit Ablauf und Download-Grenze).
CREATE TABLE IF NOT EXISTS links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  size INTEGER NOT NULL,
  pw_hash TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_downloads INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  last_claim_at INTEGER NOT NULL DEFAULT 0,
  pw_sealed TEXT,
  src TEXT,        -- Pfad unter SERVER_DIR (NULL = hochgeladene Dateien)
  src_kind TEXT    -- zip = direkt ausliefern, pack = beim Herunterladen packen
);
-- Eine Freischaltung (Passwort richtig) = hoechstens EIN gezaehlter Download.
-- Fortsetzen/Teilabrufe derselben Freischaltung zaehlen nicht erneut, eine
-- neue Freischaltung schon - so laesst sich die Grenze nicht mit Range-Tricks umgehen.
CREATE TABLE IF NOT EXISTS link_grants (
  nonce TEXT PRIMARY KEY,
  link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  claimed INTEGER NOT NULL DEFAULT 0
);
-- Dateien eines Teilen-Links (mehrere pro Link). Liegen als /data/links/<link>/<idx>.
CREATE TABLE IF NOT EXISTS link_files (
  link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  idx INTEGER NOT NULL,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  PRIMARY KEY (link_id, idx)
);
-- Welche Dateien eine Freischaltung schon komplett geladen hat.
CREATE TABLE IF NOT EXISTS grant_files (
  nonce TEXT NOT NULL REFERENCES link_grants(nonce) ON DELETE CASCADE,
  idx INTEGER NOT NULL,
  served INTEGER NOT NULL DEFAULT 0,   -- schon ausgelieferte Bytes (gegen Range-Tricks)
  PRIMARY KEY (nonce, idx)
);
-- Einstellungen aus der Verwaltung (ueberschreiben die Startwerte).
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- Aktivitaet fuer die Uebersicht (nur die letzten Eintraege, ohne IP-Adressen).
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS shares (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  quota_mb INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_shares (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  share_id INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, share_id)
);
"""

# Ordnernamen landen direkt in der Adresse: klein, harmlos, nicht mit "_"
# beginnend (das ist fuer /_static, /_login usw. reserviert).
_SHARE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
RESERVED_SHARES = {"s"}  # /s/... = Teilen-Links


class _ShareRe:
    """Wie ein Regex nutzbar (.match), schliesst aber reservierte Namen aus."""

    def match(self, name: str):
        return None if name in RESERVED_SHARES else _SHARE_PATTERN.match(name or "")


SHARE_RE = _ShareRe()
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}$")


def connect() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        os.makedirs(config.DATA_DIR, exist_ok=True)
        os.makedirs(config.FILES_DIR, exist_ok=True)
        _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, isolation_level=None)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA foreign_keys = ON")
        _conn.execute("PRAGMA journal_mode = WAL")
        _conn.executescript(SCHEMA)
        _migrate(_conn)
    return _conn


# Spalten, die nach 0.2.0 dazugekommen sind (bestehende Datenbanken erweitern).
_ADMIN_COLUMNS = {
    "totp_secret": "TEXT",           # Base32, nur gesetzt wenn 2-Wege aktiv
    "totp_pending": "TEXT",          # Geheimnis waehrend der Einrichtung
    "totp_last": "INTEGER NOT NULL DEFAULT 0",  # zuletzt benutzter Zeitschritt
    "recovery": "TEXT NOT NULL DEFAULT '[]'",   # JSON-Liste gehashter Notfall-Codes
    "epoch": "INTEGER NOT NULL DEFAULT 0",      # +1 beim Abmelden = alte Sitzungen ungueltig
}


def _migrate(conn: sqlite3.Connection) -> None:
    user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    if "kind" not in user_cols:
        # 'friend' = Browser-Login + Ordner, 'store' = nur SelfStore-Geraete (kein Browser-Login).
        conn.execute("ALTER TABLE users ADD COLUMN kind TEXT NOT NULL DEFAULT 'friend'")
        # Bisher per Code angelegte Nutzer (haben Geraete) sind SelfStore-Nutzer.
        conn.execute("UPDATE users SET kind = 'store' WHERE id IN (SELECT DISTINCT user_id FROM devices)")
    if "epoch" not in user_cols:
        # +1 beim Abmelden im Browser = alte Sitzungs-Cookies dieses Freundes ungueltig.
        conn.execute("ALTER TABLE users ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0")
    # SelfStore-Nutzer haben NIE ein gueltiges Konto-Passwort (auch nach Migration).
    conn.execute("UPDATE users SET pw_hash = '!no-login' WHERE kind = 'store' AND pw_hash != '!no-login'")
    share_cols = {r[1] for r in conn.execute("PRAGMA table_info(shares)")}
    if "quota_mb" not in share_cols:
        conn.execute("ALTER TABLE shares ADD COLUMN quota_mb INTEGER NOT NULL DEFAULT 0")  # 0 = ohne Grenze
    link_cols = {r[1] for r in conn.execute("PRAGMA table_info(links)")}
    if "last_claim_at" not in link_cols:
        conn.execute("ALTER TABLE links ADD COLUMN last_claim_at INTEGER NOT NULL DEFAULT 0")
    if "pw_sealed" not in link_cols:
        conn.execute("ALTER TABLE links ADD COLUMN pw_sealed TEXT")
    if "src" not in link_cols:
        conn.execute("ALTER TABLE links ADD COLUMN src TEXT")
    if "src_kind" not in link_cols:
        conn.execute("ALTER TABLE links ADD COLUMN src_kind TEXT")
    have = {r[1] for r in conn.execute("PRAGMA table_info(admin)")}
    for col, decl in _ADMIN_COLUMNS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE admin ADD COLUMN {col} {decl}")


def reset_for_tests() -> None:
    global _conn
    if _conn is not None:
        _conn.close()
    _conn = None


def q(sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    with _lock:
        return connect().execute(sql, args).fetchall()


def x(sql: str, args: tuple = ()) -> int:
    with _lock:
        cur = connect().execute(sql, args)
        return cur.lastrowid or cur.rowcount


# --- Verwalter -------------------------------------------------------------

def get_admin():
    rows = q("SELECT * FROM admin WHERE id = 1")
    return rows[0] if rows else None


def create_admin(username: str, pw_hash: str) -> bool:
    try:
        x("INSERT INTO admin (id, username, pw_hash) VALUES (1, ?, ?)", (username, pw_hash))
        return True
    except sqlite3.IntegrityError:
        return False


def set_admin(username: str, pw_hash: str) -> None:
    x("INSERT INTO admin (id, username, pw_hash) VALUES (1, ?, ?) "
      "ON CONFLICT(id) DO UPDATE SET username = excluded.username, pw_hash = excluded.pw_hash",
      (username, pw_hash))


def set_admin_totp(secret: str | None, recovery_json: str, last: int = 0) -> None:
    x("UPDATE admin SET totp_secret = ?, totp_pending = NULL, recovery = ?, totp_last = ? WHERE id = 1",
      (secret, recovery_json, last))


def set_admin_totp_pending(secret: str | None) -> None:
    x("UPDATE admin SET totp_pending = ? WHERE id = 1", (secret,))


def set_admin_totp_last(counter: int) -> bool:
    """Nur wenn der Schritt neuer ist als der zuletzt benutzte (True = verbraucht)."""
    with _lock:
        cur = connect().execute("UPDATE admin SET totp_last = ? WHERE id = 1 AND totp_last < ?", (counter, counter))
        return cur.rowcount == 1


def set_admin_recovery(recovery_json: str) -> None:
    x("UPDATE admin SET recovery = ? WHERE id = 1", (recovery_json,))


def bump_admin_epoch() -> None:
    x("UPDATE admin SET epoch = epoch + 1 WHERE id = 1")


# --- Freunde ---------------------------------------------------------------

def all_devices_of_kind(kind: str):
    return q("SELECT d.*, u.name AS user_name FROM devices d JOIN users u ON u.id = d.user_id "
             "WHERE u.kind = ? ORDER BY u.name, d.created_at", (kind,))


def count_devices() -> int:
    return q("SELECT COUNT(*) AS n FROM devices")[0]["n"]


def all_devices():
    return q("SELECT d.*, u.name AS user_name FROM devices d JOIN users u ON u.id = d.user_id ORDER BY u.name, d.created_at")


def list_users(kind: str | None = None):
    if kind:
        return q("SELECT * FROM users WHERE kind = ? ORDER BY name COLLATE NOCASE", (kind,))
    return q("SELECT * FROM users ORDER BY name COLLATE NOCASE")


def get_user(user_id: int):
    rows = q("SELECT * FROM users WHERE id = ?", (user_id,))
    return rows[0] if rows else None


def get_user_by_name(name: str):
    rows = q("SELECT * FROM users WHERE name = ?", (name,))
    return rows[0] if rows else None


def create_user(name: str, pw_hash: str, kind: str = "friend") -> int:
    return x("INSERT INTO users (name, pw_hash, created_at, kind) VALUES (?, ?, ?, ?)",
             (name, pw_hash, int(time.time()), kind))


def bump_user_epoch(user_id: int) -> None:
    x("UPDATE users SET epoch = epoch + 1 WHERE id = ?", (user_id,))


def set_user_password(user_id: int, pw_hash: str) -> None:
    x("UPDATE users SET pw_hash = ? WHERE id = ?", (pw_hash, user_id))


def set_user_enabled(user_id: int, enabled: bool) -> None:
    x("UPDATE users SET enabled = ? WHERE id = ?", (1 if enabled else 0, user_id))


def delete_user(user_id: int) -> None:
    x("DELETE FROM users WHERE id = ?", (user_id,))


def touch_user(user_id: int) -> None:
    x("UPDATE users SET last_seen = ? WHERE id = ?", (int(time.time()), user_id))


# --- Geraete ---------------------------------------------------------------

def list_devices(user_id: int):
    return q("SELECT * FROM devices WHERE user_id = ? ORDER BY created_at", (user_id,))


def create_device(user_id: int, label: str, pw_hash: str) -> int:
    return x("INSERT INTO devices (user_id, label, pw_hash, created_at) VALUES (?, ?, ?, ?)",
             (user_id, label, pw_hash, int(time.time())))


def get_device(device_id: int):
    rows = q("SELECT * FROM devices WHERE id = ?", (device_id,))
    return rows[0] if rows else None


def set_device_hash(device_id: int, pw_hash: str) -> None:
    x("UPDATE devices SET pw_hash = ? WHERE id = ?", (pw_hash, device_id))


def delete_device(device_id: int) -> None:
    x("DELETE FROM devices WHERE id = ?", (device_id,))


def touch_device(device_id: int) -> None:
    x("UPDATE devices SET last_seen = ? WHERE id = ?", (int(time.time()), device_id))


# --- Teilen-Links -----------------------------------------------------------

def create_link(token: str, filename: str, size: int, pw_hash: str, note: str,
                expires_at: int, max_downloads: int, pw_sealed: str | None = None) -> int:
    return x("INSERT INTO links (token, filename, size, pw_hash, note, created_at, expires_at, max_downloads, pw_sealed) "
             "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
             (token, filename, size, pw_hash, note, int(time.time()), expires_at, max_downloads, pw_sealed))


def list_links():
    return q("SELECT * FROM links ORDER BY created_at DESC")


def get_link(link_id: int):
    rows = q("SELECT * FROM links WHERE id = ?", (link_id,))
    return rows[0] if rows else None


def get_link_by_token(token: str):
    rows = q("SELECT * FROM links WHERE token = ?", (token,))
    return rows[0] if rows else None


def set_link_source(link_id: int, src: str, kind: str) -> None:
    x("UPDATE links SET src = ?, src_kind = ? WHERE id = ?", (src, kind, link_id))


def set_link_password(link_id: int, pw_hash: str, pw_sealed: str) -> None:
    x("UPDATE links SET pw_hash = ?, pw_sealed = ?, failures = 0 WHERE id = ?", (pw_hash, pw_sealed, link_id))


def delete_link(link_id: int) -> None:
    x("DELETE FROM links WHERE id = ?", (link_id,))


def add_link_file(link_id: int, idx: int, name: str, size: int) -> None:
    x("INSERT INTO link_files (link_id, idx, name, size) VALUES (?, ?, ?, ?)", (link_id, idx, name, size))


def link_files(link_id: int):
    return q("SELECT * FROM link_files WHERE link_id = ? ORDER BY idx", (link_id,))


def set_link_meta(link_id: int, title: str, size: int) -> None:
    x("UPDATE links SET filename = ?, size = ? WHERE id = ?", (title, size, link_id))


def grant_take_file(nonce: str, idx: int, size: int = 0, read_only: bool = False) -> bool:
    """Datei fuer diese Freischaltung als komplett geladen markieren.
    False = wurde mit dieser Freischaltung schon komplett geladen.
    read_only prueft nur, ohne einzufuegen."""
    with _lock:
        if read_only:
            return not bool(connect().execute(
                "SELECT 1 FROM grant_files WHERE nonce = ? AND idx = ?", (nonce, idx)).fetchone())
        cur = connect().execute("INSERT OR IGNORE INTO grant_files (nonce, idx, served) VALUES (?, ?, ?)",
                                (nonce, idx, size))
        return cur.rowcount == 1


def grant_add_served(nonce: str, idx: int, nbytes: int, cap: int, read_only: bool = False) -> bool:
    """Fortsetzen: nur fuer schon begonnene Dateien und nur bis zur Obergrenze
    an insgesamt ausgelieferten Bytes (sonst liesse sich per Range alles
    beliebig oft neu laden). read_only prueft dieselbe Bedingung ohne UPDATE."""
    with _lock:
        if read_only:
            return bool(connect().execute(
                "SELECT 1 FROM grant_files WHERE nonce = ? AND idx = ? AND served + ? <= ?",
                (nonce, idx, nbytes, cap)).fetchone())
        cur = connect().execute(
            "UPDATE grant_files SET served = served + ? WHERE nonce = ? AND idx = ? AND served + ? <= ?",
            (nbytes, nonce, idx, nbytes, cap))
        return cur.rowcount == 1


PREVIEW_OFFSET = 1_000_000  # eigener Zaehler fuer Vorschauen in grant_files


def grant_take_start(nonce: str, idx: int, limit: int, read_only: bool = False) -> bool:
    """Start eines gepackten Downloads zaehlen (served = Anzahl Starts)."""
    with _lock:
        c = connect()
        if read_only:
            row = c.execute("SELECT served FROM grant_files WHERE nonce = ? AND idx = ?", (nonce, idx)).fetchone()
            return not row or row["served"] < limit
        c.execute("INSERT OR IGNORE INTO grant_files (nonce, idx, served) VALUES (?, ?, 0)", (nonce, idx))
        cur = c.execute("UPDATE grant_files SET served = served + 1 WHERE nonce = ? AND idx = ? AND served < ?",
                        (nonce, idx, limit))
        return cur.rowcount == 1


def grant_refund(nonce: str, idx: int, nbytes: int) -> None:
    """Reservierte, aber nicht gesendete Bytes zurueckgeben."""
    with _lock:
        connect().execute("UPDATE grant_files SET served = MAX(0, served - ?) WHERE nonce = ? AND idx = ?",
                          (nbytes, nonce, idx))


def grant_room(nonce: str, idx: int, nbytes: int, cap: int) -> bool:
    """Datei mit dieser Freischaltung begonnen und noch Platz fuer nbytes?"""
    return grant_add_served(nonce, idx, nbytes, cap, read_only=True)


def grant_preview(nonce: str, idx: int, nbytes: int, cap: int, read_only: bool = False) -> bool:
    """Vorschau-Bytes pro Freischaltung und Bild begrenzen (ein paar Mal ansehen
    ja, beliebig oft herunterladen nein). read_only prueft ohne INSERT/UPDATE."""
    with _lock:
        c = connect()
        if read_only:
            row = c.execute(
                "SELECT COALESCE((SELECT served FROM grant_files WHERE nonce = ? AND idx = ?), 0) + ? <= ?",
                (nonce, idx + PREVIEW_OFFSET, nbytes, cap)).fetchone()
            return bool(row[0])
        c.execute("INSERT OR IGNORE INTO grant_files (nonce, idx, served) VALUES (?, ?, 0)",
                  (nonce, idx + PREVIEW_OFFSET))
        cur = c.execute("UPDATE grant_files SET served = served + ? WHERE nonce = ? AND idx = ? AND served + ? <= ?",
                        (nbytes, nonce, idx + PREVIEW_OFFSET, nbytes, cap))
        return cur.rowcount == 1


def grant_has_files(nonce: str) -> bool:
    return bool(q("SELECT 1 FROM grant_files WHERE nonce = ? AND idx < ? LIMIT 1", (nonce, PREVIEW_OFFSET)))


# --- Einstellungen + Aktivitaet --------------------------------------------

def get_setting(key: str, default: str | None = None) -> str | None:
    rows = q("SELECT value FROM settings WHERE key = ?", (key,))
    return rows[0]["value"] if rows else default


def set_setting(key: str, value: str) -> None:
    x("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      (key, value))


EVENT_KEEP = 300


def log_event(kind: str, detail: str = "") -> None:
    with _lock:
        c = connect()
        c.execute("INSERT INTO events (ts, kind, detail) VALUES (?, ?, ?)", (int(time.time()), kind, detail[:120]))
        c.execute("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?", (EVENT_KEEP,))


def recent_events(limit: int = 15):
    return q("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))


def count_events_since(kind: str, since: int) -> int:
    return q("SELECT COUNT(*) AS n FROM events WHERE kind = ? AND ts >= ?", (kind, since))[0]["n"]


def create_grant(nonce: str, link_id: int) -> None:
    x("INSERT INTO link_grants (nonce, link_id, created_at) VALUES (?, ?, ?)", (nonce, link_id, int(time.time())))


def use_grant(nonce: str, link_id: int, max_age: int, resume: bool = False, read_only: bool = False) -> bool:
    """Download fuer diese Freischaltung erlauben. Beim ERSTEN Abruf wird
    atomar ein Download gezaehlt; spaetere Abrufe derselben Freischaltung
    (Fortsetzen, Teilbereiche) sind frei, solange sie jung genug ist.
    read_only prueft dieselbe Bedingung ohne UPDATE."""
    now = int(time.time())
    with _lock:
        c = connect()
        if read_only:
            g = c.execute("SELECT claimed, created_at FROM link_grants WHERE nonce = ? AND link_id = ?",
                          (nonce, link_id)).fetchone()
            if not g or g["created_at"] < now - max_age:
                return False
            if g["claimed"]:
                return resume
            return bool(c.execute(
                "SELECT 1 FROM links WHERE id = ? AND expires_at > ? "
                "AND (max_downloads = 0 OR downloads < max_downloads)", (link_id, now)).fetchone())
        c.execute("BEGIN IMMEDIATE")
        try:
            g = c.execute("SELECT claimed, created_at FROM link_grants WHERE nonce = ? AND link_id = ?",
                          (nonce, link_id)).fetchone()
            if not g or g["created_at"] < now - max_age:
                c.execute("ROLLBACK")
                return False
            if g["claimed"]:
                # Schon gezaehlt: nur Fortsetzen (Range) ist frei, ein kompletter
                # neuer Abruf braucht eine neue Freischaltung.
                c.execute("COMMIT")
                return resume
            cur = c.execute(
                "UPDATE links SET downloads = downloads + 1, last_claim_at = ? WHERE id = ? AND expires_at > ? "
                "AND (max_downloads = 0 OR downloads < max_downloads)", (now, link_id, now))
            if cur.rowcount != 1:
                c.execute("ROLLBACK")
                return False
            c.execute("UPDATE link_grants SET claimed = 1 WHERE nonce = ?", (nonce,))
            c.execute("COMMIT")
            return True
        except Exception:
            c.execute("ROLLBACK")
            raise


def prune_grants(max_age: int, max_age_zip: int) -> None:
    """Alte Freischaltungen loeschen; fertige ZIPs vom Server duerfen laenger
    fortgesetzt werden."""
    now = int(time.time())
    x("DELETE FROM link_grants WHERE created_at < ? AND (created_at < ? OR link_id NOT IN "
      "(SELECT id FROM links WHERE src_kind = 'zip'))", (now - max_age, now - max_age_zip))


def note_link_failure(link_id: int) -> None:
    x("UPDATE links SET failures = failures + 1 WHERE id = ?", (link_id,))


# --- Ordner ----------------------------------------------------------------

def list_shares():
    return q("SELECT * FROM shares ORDER BY name")


def get_share(name: str):
    rows = q("SELECT * FROM shares WHERE name = ?", (name,))
    return rows[0] if rows else None


def create_share(name: str, quota_mb: int = 0) -> int:
    return x("INSERT INTO shares (name, quota_mb) VALUES (?, ?)", (name, quota_mb))


def set_share_quota(share_id: int, quota_mb: int) -> None:
    x("UPDATE shares SET quota_mb = ? WHERE id = ?", (quota_mb, share_id))


def delete_share(share_id: int) -> None:
    x("DELETE FROM shares WHERE id = ?", (share_id,))


def user_share_ids(user_id: int) -> set[int]:
    return {r["share_id"] for r in q("SELECT share_id FROM user_shares WHERE user_id = ?", (user_id,))}


def set_user_shares(user_id: int, share_ids: set[int]) -> None:
    with _lock:
        c = connect()
        c.execute("BEGIN")
        try:
            c.execute("DELETE FROM user_shares WHERE user_id = ?", (user_id,))
            c.executemany("INSERT INTO user_shares (user_id, share_id) VALUES (?, ?)",
                          [(user_id, s) for s in sorted(share_ids)])
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise


def shares_for_user(user_id: int):
    return q("SELECT s.* FROM shares s JOIN user_shares us ON us.share_id = s.id "
             "WHERE us.user_id = ? ORDER BY s.name", (user_id,))


def user_may_read(user_id: int, share_name: str) -> bool:
    return bool(q("SELECT 1 FROM shares s JOIN user_shares us ON us.share_id = s.id "
                  "WHERE us.user_id = ? AND s.name = ?", (user_id, share_name)))

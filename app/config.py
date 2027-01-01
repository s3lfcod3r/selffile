"""Einstellungen aus Umgebungsvariablen (einmal beim Start gelesen)."""
import ipaddress
import os

APP_NAME = "SelfFile"
VERSION = "0.8.1"

DATA_DIR = os.environ.get("DATA_DIR", "/data")
FILES_DIR = os.path.join(DATA_DIR, "files")
DB_PATH = os.path.join(DATA_DIR, "selffile.db")
SECRET_PATH = os.path.join(DATA_DIR, "secret.key")

# Zwei getrennte Tueren: die oeffentliche Seite kann nur ausliefern,
# Verwaltung (Hochladen, Logins) laeuft auf einem eigenen Port, der nur im
# Heimnetz veroeffentlicht und NIE ueber den Proxy freigegeben wird.
PUBLIC_PORT = int(os.environ.get("PUBLIC_PORT", "8094"))
ADMIN_PORT = int(os.environ.get("ADMIN_PORT", "8095"))

# Adresse, unter der Freunde die Seite erreichen (nur fuer Anzeige/Hinweise).
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")

# Nur von diesen Adressen wird X-Forwarded-For geglaubt (Reverse-Proxy).
TRUSTED_PROXIES = [
    ipaddress.ip_network(p.strip(), strict=False)
    for p in os.environ.get("TRUSTED_PROXIES", "").split(",")
    if p.strip()
]

# Verwaltung nur von privaten Adressen (Heimnetz/VPN). Nur abschalten, wenn
# du genau weisst, warum (z. B. Verwaltung bewusst hinter eigenem Schutz).
ADMIN_ALLOW_PUBLIC = os.environ.get("ADMIN_ALLOW_PUBLIC", "") == "1"

# Optional enger: nur diese Netze duerfen in die Verwaltung (z. B. "192.168.1.0/24,10.8.0.0/24").
# Leer = alle privaten Adressen. Schliesst u. a. Dockers internen Zwischen-Proxy aus,
# ueber den IPv6-Anfragen mit einer internen Absenderadresse ankommen koennen.
ADMIN_NETS = [
    ipaddress.ip_network(p.strip(), strict=False)
    for p in os.environ.get("ADMIN_NETS", "").split(",")
    if p.strip()
]

# Zusaetzliche Namen, unter denen die Verwaltung aufgerufen werden darf
# (Standard: nur ueber IP-Adresse, Schutz gegen DNS-Rebinding).
ADMIN_HOSTS = {h.strip().lower() for h in os.environ.get("ADMIN_HOSTS", "").split(",") if h.strip()}

# Pairing-Dienst von SelfStore ("Per Web hinzufuegen"). Sieht nur Geheimtext.
PAIR_ENDPOINT = os.environ.get("PAIR_ENDPOINT", "https://selfstore-pair.s3lfcod3r.workers.dev").rstrip("/")

# Zeitzone fuer angezeigte Zeiten (Ablauf der Links usw.).
TIMEZONE = os.environ.get("TZ_NAME", os.environ.get("TZ", "Europe/Berlin"))

# Groesste Datei, die hochgeladen werden darf (MB).
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "2048"))

# Ordner auf dem Server, aus dem sich ohne Hochladen teilen laesst (nur lesend
# einbinden). Fertige ZIPs gehen direkt raus, alles andere packt SelfFile beim
# Herunterladen - aber nur bis PACK_LIMIT_MB, weil das nicht fortsetzbar ist.
SERVER_DIR = os.environ.get("SERVER_DIR", "/server")
PACK_LIMIT_MB = int(os.environ.get("PACK_LIMIT_MB", "5120"))

# Schutz gegen Passwort-Raten: so viele Fehlversuche pro Adresse im Fenster,
# danach Sperre fuer LOCK_MINUTES.
FAIL_LIMIT = int(os.environ.get("FAIL_LIMIT", "10"))
FAIL_WINDOW_MINUTES = int(os.environ.get("FAIL_WINDOW_MINUTES", "10"))
LOCK_MINUTES = int(os.environ.get("LOCK_MINUTES", "15"))

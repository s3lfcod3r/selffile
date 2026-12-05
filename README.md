<div align="center">

<img src="assets/logo.png" width="240" alt="SelfFile logo" />

**A tiny, hardened file server for sharing files with friends — one login per friend, share links that delete themselves.**<br>
*Ein kleiner, gehärteter Datei-Server zum Teilen mit Freunden — ein Login pro Freund, Teilen-Links, die sich selbst löschen.*

[![Build](https://github.com/s3lfcod3r/selffile/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/s3lfcod3r/selffile/actions/workflows/docker-publish.yml)
![Version](https://img.shields.io/badge/version-0.4.1-33A78C)
![License](https://img.shields.io/badge/license-MIT-8A9CAA)
![Backend](https://img.shields.io/badge/backend-FastAPI-1F7763)
![Web](https://img.shields.io/badge/web-Jinja2%20%2B%20vanilla%20JS-43D3AD)
![Deploy](https://img.shields.io/badge/deploy-GHCR%20%2B%20Unraid-6F95AD)

**[🇬🇧 English](#-english) · [🇩🇪 Deutsch](#-deutsch)**

📰 **What's new / Neuigkeiten** → [CHANGELOG.md](CHANGELOG.md)

</div>

---

<a id="-english"></a>

## 🇬🇧 English

SelfFile shares files with a handful of people — and nothing else. Friends get their own login and see only the folders you allow; for one-off files you create a share link with a password, an expiry and a download limit, and the file deletes itself afterwards. It is **not** a sync tool, not a cloud office and not a media server.

Part of the **Self** family (SelfStore, SelfMailer, SelfDashboard …) — same design system, same deploy style (GHCR → Unraid).

> **TL;DR** — download-only public port · separate admin port · one login per friend · share links with password, expiry & auto-delete · connect SelfStore devices by code · TOTP for the admin · minimal image, runs without root.

### 📑 Table of contents

[Features](#en-features) · [Share links](#en-share-links) · [Connect devices by code](#en-pairing) · [Architecture](#en-architecture) · [Quick start](#en-quick-start) · [Unraid](#en-unraid) · [Configuration](#en-configuration) · [Backups](#en-backups) · [Security](#en-security) · [Tech stack](#en-tech-stack) · [Development](#en-development) · [Roadmap](#en-roadmap)

<a id="en-features"></a>

### ✨ Features

**📁 Folders & friends**
- **Folders** with files you upload in the admin page.
- **One login per friend** — each friend sees only the folders you tick; block, reset or delete a single friend without bothering the others.
- Friends sign in on the public page and **download** — nothing else is possible there.

**🔗 Share links**
- **Link + password** for a single file, valid **1 hour to 30 days**, **once, 5× or unlimited** downloads.
- Expired or used-up links **delete their file automatically**; revoke any link at any time.

**📲 SelfStore source**
- A folder with a `catalog.json` and APKs works as a **private SelfStore source**.
- **Connect a device by code:** your friend shows a code in SelfStore, you type it into the admin page — the device gets its own password, end-to-end encrypted.

**🔐 Security & platform**
- **Two doors:** the public port only serves files, the admin port stays on your home network / VPN.
- **Two-step sign-in (TOTP)** for the admin, with one-time recovery codes.
- **Minimal image** (Chainguard/Wolfi, no shell, no package manager), runs as `nobody`, read-only root file system.
- **12 languages** (de, en, fr, it, es, pt, nl, pl, cs, da, sv, fi), Self design system, fonts shipped locally.

<a id="en-share-links"></a>

### 🔗 Share links

1. Admin page → **Share links** → choose a file, how long it is valid and how often it may be downloaded.
2. You get a **link** and a **password** (both can be copied again later; the password is stored encrypted).
3. Send them separately (e.g. link by chat, password by phone) — or use the **link with built-in password** (`…/s/<token>#pw=…`; the part after `#` never reaches the server).
4. The recipient enters the password and downloads. Without the password not even the file name is shown.

> **💡 Tip:** an interrupted download can be resumed — it is not counted again. A new, complete download needs a new unlock.

<a id="en-pairing"></a>

### 📲 Connect devices by code

1. Your friend opens **SelfStore → Sources → Add via web**; the device shows a code like `7K2Q9XAB-4H7PNM`.
2. In the admin page, enter the code, pick the friend (or create one), a device name and the folder with the `catalog.json` → **Connect**.
3. SelfFile creates a password for this device and hands `{address, user, password}` to the device through SelfStore's pairing relay, **encrypted with the second half of the code** (AES-256-GCM) — the relay only sees ciphertext.
4. The device asks “Add?” — confirm, done. Each device can be removed on its own (max. 5 per friend).

<a id="en-architecture"></a>

### 🧭 Architecture

```text
 Friends / recipients              Reverse proxy (TLS)            SelfFile container
 ─────────────────────             ───────────────────            ──────────────────────────────
 Browser, SelfStore  ── https ──▶  files.example.com  ──────▶  :8094 public   (download only)
                                                                      │
 You (home network / VPN) ─────────── http ────────────────▶  :8095 admin    (folders, uploads,
                                                                      │        friends, links, 2FA)
                                                                      ▼
                                                             /data  SQLite · secret.key · files · links
```

<a id="en-quick-start"></a>

### 🚀 Quick start (Docker)

```bash
mkdir selffile && cd selffile
curl -O https://raw.githubusercontent.com/s3lfcod3r/selffile/main/docker-compose.yml
# set PUBLIC_URL and TRUSTED_PROXIES in docker-compose.yml
docker compose up -d
```

Open `http://<host>:8095` → create the admin account, then turn on two-step sign-in via the gear menu. Put **only port 8094** behind your reverse proxy.

<a id="en-unraid"></a>

### 📦 Unraid

Add the template from
`https://raw.githubusercontent.com/s3lfcod3r/selffile/main/unraid/selffile.xml`
or import it under *Docker → Add Container → Template*.

> **⚠️ Admin port:** never forward port `8095` through your reverse proxy — use your VPN to manage SelfFile from outside.

> **⚠️ Permissions:** the container drops to uid `99` / gid `100` (`nobody:users`) before it accepts requests.

<a id="en-configuration"></a>

### ⚙️ Configuration

Environment variables (no prefix).

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PUBLIC_URL` | ✅ for links/pairing | – | Public https address, e.g. `https://files.example.com` |
| `TRUSTED_PROXIES` | recommended | – | IP/network of your reverse proxy — only it may set `X-Forwarded-For` |
| `MAX_UPLOAD_MB` | – | `2048` | Largest upload |
| `FAIL_LIMIT` / `FAIL_WINDOW_MINUTES` / `LOCK_MINUTES` | – | `10` / `10` / `15` | Lockout against password guessing |
| `ADMIN_HOSTS` | – | – | Extra host names allowed for the admin page (default: IP addresses only) |
| `PAIR_ENDPOINT` | – | SelfStore relay | Pairing relay for “connect by code” |
| `TZ_NAME` | – | `Europe/Berlin` | Time zone for displayed times |
| `PUBLIC_PORT` / `ADMIN_PORT` | – | `8094` / `8095` | Ports inside the container |

<a id="en-backups"></a>

### 💾 Backups

Everything lives in `/data`: `selffile.db` (SQLite), `secret.key` (signs sessions and encrypts link passwords), `files/` (folders) and `links/` (share-link files). Back up the whole folder while the container is stopped, or with your normal appdata backup.

**Restore** — put the folder back and start the container:

```bash
docker stop selffile
cp -a /backup/selffile/. /mnt/user/appdata/selffile/
docker start selffile
```

<a id="en-security"></a>

### 🛡️ Security

- The public port has **no** route to upload, change or delete anything; the admin page answers only on IP addresses (DNS-rebinding guard) and uses CSRF tokens.
- Passwords: PBKDF2 (accounts), salted SHA-256 for machine-generated secrets (~80 bit); TOTP with replay protection and an account-wide limit of 5 wrong codes per 15 min.
- **Lockout** per IP (IPv6 per /64); attempts are counted **before** checking, so parallel requests cannot outrun it; request bodies are size-limited.
- Share links: 128-bit tokens, one counted download per unlock, no path escape (files are stored as `<id>/file`), HTML/SVG only served as download, strict CSP.
- Container: Chainguard base pinned by digest, all Python packages locked, `--read-only`, `cap-drop ALL`, `no-new-privileges`, memory and PID limits.
- **Deliberate trade-offs:** failed logins answer `403` (not `401`) so proxies that ban on `401` do not lock out a friend who mistyped; link passwords are stored encrypted so you can copy them again; the pairing code's key part has 6 characters (SelfStore's format), the relay keeps the ciphertext for at most 3 minutes.

Security update history → [CHANGELOG.md](CHANGELOG.md) (entries marked 🔒).

<a id="en-tech-stack"></a>

### 🧱 Tech stack

| Part | Tech |
|---|---|
| Backend | Python 3.15 · FastAPI · Starlette · Uvicorn · SQLite · cryptography |
| Web | Jinja2 · vanilla JS · Self design system (tokens.css + components.css) |
| Deploy | Docker (multi-stage, Chainguard/Wolfi, non-root) · GHCR · Unraid |

<a id="en-development"></a>

### 🛠️ Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
DATA_DIR=./data PUBLIC_URL=https://files.example.com python -m app.main
```

**Tests:**

```bash
python -m pytest -q
```

<a id="en-roadmap"></a>

### 🗺️ Roadmap

- [x] Download-only public port, one login per friend
- [x] Private SelfStore source + connect devices by code
- [x] Two-step sign-in for the admin
- [x] Share links with password, expiry, download limit and auto-delete
- [ ] Several files in one share link (zip on download)
- [ ] Optional e-mail notification when a link was downloaded

<p align="right"><a href="#-english">⬆ back to top</a></p>

---

<a id="-deutsch"></a>

## 🇩🇪 Deutsch

SelfFile teilt Dateien mit ein paar Leuten — und sonst nichts. Freunde bekommen einen eigenen Login und sehen nur die Ordner, die du freigibst; für einzelne Dateien erstellst du einen Teilen-Link mit Passwort, Ablaufzeit und Download-Grenze, danach löscht sich die Datei selbst. Es ist **kein** Sync-Werkzeug, keine Cloud-Office-Lösung und kein Medienserver.

Teil der **Self**-Familie (SelfStore, SelfMailer, SelfDashboard …) — gleiches Design-System, gleicher Deploy-Stil (GHCR → Unraid).

> **Kurz** — öffentlicher Port nur zum Herunterladen · eigener Verwaltungs-Port · ein Login pro Freund · Teilen-Links mit Passwort, Ablauf & Auto-Löschen · SelfStore-Geräte per Code verbinden · 2-Wege-Anmeldung für die Verwaltung · minimales Image, läuft ohne Root.

### 📑 Inhaltsverzeichnis

[Funktionen](#de-funktionen) · [Teilen-Links](#de-teilen-links) · [Geräte per Code verbinden](#de-pairing) · [Architektur](#de-architektur) · [Schnellstart](#de-schnellstart) · [Unraid](#de-unraid) · [Konfiguration](#de-konfiguration) · [Backups](#de-backups) · [Sicherheit](#de-sicherheit) · [Tech-Stack](#de-tech-stack) · [Entwicklung](#de-entwicklung) · [Roadmap](#de-roadmap)

<a id="de-funktionen"></a>

### ✨ Funktionen

**📁 Ordner & Freunde**
- **Ordner** mit Dateien, die du in der Verwaltung hochlädst.
- **Ein Login pro Freund** — jeder sieht nur die Ordner, die du anhakst; einen einzelnen Freund sperren, zurücksetzen oder löschen, ohne die anderen zu stören.
- Freunde melden sich auf der öffentlichen Seite an und **laden herunter** — mehr geht dort nicht.

**🔗 Teilen-Links**
- **Link + Passwort** für eine einzelne Datei, gültig **1 Stunde bis 30 Tage**, **1×, 5× oder unbegrenzt** herunterladbar.
- Abgelaufene oder aufgebrauchte Links **löschen ihre Datei automatisch**; jeder Link lässt sich jederzeit zurückziehen.

**📲 SelfStore-Quelle**
- Ein Ordner mit `catalog.json` und APKs funktioniert als **private SelfStore-Quelle**.
- **Gerät per Code verbinden:** Dein Freund lässt sich in SelfStore einen Code anzeigen, du tippst ihn in der Verwaltung ein — das Gerät bekommt ein eigenes Passwort, Ende-zu-Ende verschlüsselt.

**🔐 Sicherheit & Plattform**
- **Zwei Türen:** Der öffentliche Port liefert nur aus, der Verwaltungs-Port bleibt im Heimnetz / VPN.
- **2-Wege-Anmeldung (TOTP)** für die Verwaltung, mit einmaligen Notfall-Codes.
- **Minimales Image** (Chainguard/Wolfi, keine Shell, kein Paketmanager), läuft als `nobody`, schreibgeschütztes Dateisystem.
- **12 Sprachen** (de, en, fr, it, es, pt, nl, pl, cs, da, sv, fi), Self-Design, Schriften lokal.

<a id="de-teilen-links"></a>

### 🔗 Teilen-Links

1. Verwaltung → **Teilen-Links** → Datei wählen, Gültigkeit und Anzahl Downloads einstellen.
2. Du bekommst einen **Link** und ein **Passwort** (beides später noch kopierbar; das Passwort liegt verschlüsselt).
3. Getrennt verschicken (z. B. Link per Chat, Passwort per Anruf) — oder den **Link mit eingebautem Passwort** nehmen (`…/s/<token>#pw=…`; der Teil nach `#` erreicht nie den Server).
4. Der Empfänger gibt das Passwort ein und lädt herunter. Ohne Passwort sieht er nicht einmal den Dateinamen.

> **💡 Tipp:** Ein abgebrochener Download lässt sich fortsetzen — er zählt nicht erneut. Ein neuer, kompletter Download braucht eine neue Freischaltung.

<a id="de-pairing"></a>

### 📲 Geräte per Code verbinden

1. Dein Freund öffnet **SelfStore → Quellen → Per Web hinzufügen**; das Gerät zeigt einen Code wie `7K2Q9XAB-4H7PNM`.
2. In der Verwaltung den Code eingeben, Freund wählen (oder neu anlegen), Gerätename und den Ordner mit der `catalog.json` → **Verbinden**.
3. SelfFile legt für dieses Gerät ein Passwort an und übergibt `{Adresse, Benutzer, Passwort}` über den Pairing-Dienst von SelfStore, **verschlüsselt mit der zweiten Hälfte des Codes** (AES-256-GCM) — der Dienst sieht nur Geheimtext.
4. Das Gerät fragt „Hinzufügen?" — bestätigen, fertig. Jedes Gerät lässt sich einzeln entfernen (max. 5 pro Freund).

<a id="de-architektur"></a>

### 🧭 Architektur

```text
 Freunde / Empfänger               Reverse-Proxy (TLS)            SelfFile-Container
 ─────────────────────             ───────────────────            ──────────────────────────────
 Browser, SelfStore  ── https ──▶  files.example.com  ──────▶  :8094 öffentlich (nur Download)
                                                                      │
 Du (Heimnetz / VPN) ──────────────── http ────────────────▶  :8095 Verwaltung (Ordner, Uploads,
                                                                      │          Freunde, Links, 2FA)
                                                                      ▼
                                                             /data  SQLite · secret.key · files · links
```

<a id="de-schnellstart"></a>

### 🚀 Schnellstart (Docker)

```bash
mkdir selffile && cd selffile
curl -O https://raw.githubusercontent.com/s3lfcod3r/selffile/main/docker-compose.yml
# set PUBLIC_URL and TRUSTED_PROXIES in docker-compose.yml
docker compose up -d
```

`http://<host>:8095` öffnen → Verwalter-Konto anlegen, danach über das Zahnrad-Menü die 2-Wege-Anmeldung einschalten. **Nur Port 8094** hinter den Reverse-Proxy stellen.

<a id="de-unraid"></a>

### 📦 Unraid

Vorlage hinzufügen über
`https://raw.githubusercontent.com/s3lfcod3r/selffile/main/unraid/selffile.xml`
oder unter *Docker → Container hinzufügen → Vorlage* importieren.

> **⚠️ Verwaltungs-Port:** Port `8095` nie über den Reverse-Proxy freigeben — von unterwegs per VPN verwalten.

> **⚠️ Rechte:** Der Container wechselt auf uid `99` / gid `100` (`nobody:users`), bevor er Anfragen annimmt.

<a id="de-konfiguration"></a>

### ⚙️ Konfiguration

Umgebungsvariablen (ohne Präfix).

| Variable | Pflicht | Standard | Zweck |
|---|---|---|---|
| `PUBLIC_URL` | ✅ für Links/Pairing | – | Öffentliche https-Adresse, z. B. `https://files.example.com` |
| `TRUSTED_PROXIES` | empfohlen | – | IP/Netz deines Reverse-Proxys — nur er darf `X-Forwarded-For` setzen |
| `MAX_UPLOAD_MB` | – | `2048` | Größter Upload |
| `FAIL_LIMIT` / `FAIL_WINDOW_MINUTES` / `LOCK_MINUTES` | – | `10` / `10` / `15` | Sperre gegen Passwort-Raten |
| `ADMIN_HOSTS` | – | – | Zusätzliche Hostnamen für die Verwaltung (Standard: nur IP-Adressen) |
| `PAIR_ENDPOINT` | – | SelfStore-Dienst | Pairing-Dienst für „per Code verbinden" |
| `TZ_NAME` | – | `Europe/Berlin` | Zeitzone für angezeigte Zeiten |
| `PUBLIC_PORT` / `ADMIN_PORT` | – | `8094` / `8095` | Ports im Container |

<a id="de-backups"></a>

### 💾 Backups

Alles liegt in `/data`: `selffile.db` (SQLite), `secret.key` (signiert Sitzungen und verschlüsselt Link-Passwörter), `files/` (Ordner) und `links/` (Dateien der Teilen-Links). Den ganzen Ordner bei gestopptem Container sichern oder mit dem normalen Appdata-Backup.

**Wiederherstellen** — Ordner zurückkopieren und Container starten:

```bash
docker stop selffile
cp -a /backup/selffile/. /mnt/user/appdata/selffile/
docker start selffile
```

<a id="de-sicherheit"></a>

### 🛡️ Sicherheit

- Der öffentliche Port hat **keinen** Weg zum Hochladen, Ändern oder Löschen; die Verwaltung antwortet nur auf IP-Adressen (Schutz gegen DNS-Rebinding) und nutzt CSRF-Token.
- Passwörter: PBKDF2 (Konten), gesalzener SHA-256 für maschinell erzeugte Geheimnisse (~80 Bit); TOTP mit Wiederholungsschutz und kontoweit höchstens 5 falschen Codes pro 15 Min.
- **Sperre** pro IP (IPv6 pro /64); Versuche werden **vor** dem Prüfen gezählt, parallele Anfragen überholen sie also nicht; Anfragegröße begrenzt.
- Teilen-Links: 128-Bit-Token, ein gezählter Download pro Freischaltung, kein Pfad-Ausbruch möglich (Dateien liegen als `<id>/file`), HTML/SVG nur als Download, strikte CSP.
- Container: Chainguard-Basis per Digest festgelegt, alle Python-Pakete eingefroren, `--read-only`, `cap-drop ALL`, `no-new-privileges`, Speicher- und PID-Grenze.
- **Bewusste Abwägungen:** Fehlgeschlagene Anmeldungen antworten mit `403` (nicht `401`), damit Proxys, die bei `401` sperren, keinen Freund mit Tippfehler aussperren; Link-Passwörter liegen verschlüsselt, damit du sie später noch kopieren kannst; der Schlüsselteil des Pairing-Codes hat 6 Zeichen (SelfStore-Format), der Dienst hält den Geheimtext höchstens 3 Minuten.

Verlauf der Sicherheits-Updates → [CHANGELOG.md](CHANGELOG.md) (Einträge mit 🔒).

<a id="de-tech-stack"></a>

### 🧱 Tech-Stack

| Teil | Technik |
|---|---|
| Backend | Python 3.15 · FastAPI · Starlette · Uvicorn · SQLite · cryptography |
| Web | Jinja2 · vanilla JS · Self-Design-System (tokens.css + components.css) |
| Deploy | Docker (Multi-Stage, Chainguard/Wolfi, ohne Root) · GHCR · Unraid |

<a id="de-entwicklung"></a>

### 🛠️ Entwicklung

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
DATA_DIR=./data PUBLIC_URL=https://files.example.com python -m app.main
```

**Tests:**

```bash
python -m pytest -q
```

<a id="de-roadmap"></a>

### 🗺️ Roadmap

- [x] Öffentlicher Port nur zum Herunterladen, ein Login pro Freund
- [x] Private SelfStore-Quelle + Geräte per Code verbinden
- [x] 2-Wege-Anmeldung für die Verwaltung
- [x] Teilen-Links mit Passwort, Ablauf, Download-Grenze und Auto-Löschen
- [ ] Mehrere Dateien in einem Teilen-Link (Zip beim Herunterladen)
- [ ] Optional Mail-Benachrichtigung, wenn ein Link heruntergeladen wurde

<p align="right"><a href="#-deutsch">⬆ nach oben</a></p>

---

<div align="center">

**SelfFile** · part of the Self family · Teil der Self-Familie<br>
made with 📁 for self-hosting

</div>

# 📰 Changelog

Newest version first. / Neueste Version zuerst.

---

## 0.8.1 · Jan 2027 🔒
- 🇬🇧 Hardening: file names containing a backslash are neutralised when SelfFile packs a folder, so unpacking on Windows can never leave the target folder. More escape tests for share links.
- 🇩🇪 Härtung: Dateinamen mit Backslash werden beim Packen eines Ordners entschärft, damit das Entpacken unter Windows nie aus dem Zielordner führen kann. Mehr Ausbruchs-Tests für Teilen-Links.

## 0.8.0 · Jan 2027
- 🇬🇧 **Share from the server:** pick a file or folder that already lies on your server – nothing is uploaded or copied, and the files always stay in place. A finished ZIP is sent as it is (any size, resumable for up to 7 days); small folders and files are packed as ZIP during the download (up to `PACK_LIMIT_MB`, default 5 GB). Mount the folder read-only to `/server`. Resuming now counts the bytes really sent, so large downloads survive several interruptions.
- 🇩🇪 **Vom Server teilen:** Datei oder Ordner auswählen, die schon auf dem Server liegen – nichts wird hochgeladen oder kopiert, und die Dateien bleiben immer liegen. Eine fertige ZIP geht unverändert raus (beliebig groß, bis zu 7 Tage fortsetzbar); kleine Ordner und Dateien werden beim Herunterladen als ZIP gepackt (bis `PACK_LIMIT_MB`, Standard 5 GB). Den Ordner nur lesend auf `/server` einbinden. Beim Fortsetzen zählen jetzt die wirklich gesendeten Daten, damit große Downloads mehrere Abbrüche überstehen.

## 0.7.1 · Dec 2026 🔒
- 🇬🇧 Security: the forward-auth gate trusts proxy headers only for `TRUSTED_PROXIES`; missing or invalid headers are rejected, and only the last X-Forwarded-For entry is used. OPTIONS is limited to public paths. HEAD requests for files, previews and ZIP no longer change download/preview counters and keep GET headers and 404 behavior.
- 🇩🇪 Sicherheit: Die Forward-Auth-Prüfung vertraut Proxy-Headern nur bei `TRUSTED_PROXIES`; fehlende oder ungültige Header werden abgelehnt, und nur der letzte X-Forwarded-For-Eintrag zählt. OPTIONS gilt nur für öffentliche Pfade. HEAD bei Datei, Vorschau und ZIP verändert keine Download-/Vorschau-Zähler mehr und behält GET-Header/404-Verhalten.

## 0.7.0 · Dec 2026 🔒
- 🇬🇧 New forward-auth gate `/_gate` for your reverse proxy: from the internet only existing share links, SelfStore devices and the assets of the link page get through – the start page and browser sign-in stay in the home network / VPN. Optional, nothing changes until your proxy uses it.
- 🇩🇪 Neue Forward-Auth-Prüfung `/_gate` für den Reverse-Proxy: Aus dem Internet kommen nur noch vorhandene Teilen-Links, SelfStore-Geräte und die Dateien der Link-Seite durch – Startseite und Browser-Anmeldung bleiben im Heimnetz / VPN. Optional, ohne Eintrag im Proxy ändert sich nichts.

## 0.6.3 · Dec 2026 🔒
- 🇬🇧 Security: creating the first admin account needs a one-time setup code from the container log; signing out in the browser really ends that session (a copied cookie no longer works); too many wrong passwords now only lock a share link instead of deleting its files – a new password unlocks it; optional `ADMIN_NETS` limits the admin page to your own networks.
- 🇩🇪 Sicherheit: Das erste Verwalter-Konto braucht einen einmaligen Einrichtungscode aus dem Container-Log; Abmelden im Browser beendet die Sitzung wirklich (ein kopiertes Cookie gilt nicht mehr); zu viele falsche Passwörter sperren einen Teilen-Link nur noch, statt seine Dateien zu löschen – ein neues Passwort gibt ihn wieder frei; optional begrenzt `ADMIN_NETS` die Verwaltung auf die eigenen Netze.

## 0.6.2 · Dec 2026
- 🇬🇧 Admin: you stay signed in (session renews itself, up to a year – signing out, password or 2FA changes still end it), and the admin page only answers clients from the home network / VPN.
- 🇩🇪 Verwaltung: Du bleibst angemeldet (die Sitzung verlängert sich selbst, bis zu einem Jahr – Abmelden, Passwort- oder 2FA-Wechsel beenden sie weiterhin), und die Verwaltung antwortet nur noch Geräten aus dem Heimnetz / VPN.

## 0.6.1 · Dec 2026
- 🇬🇧 Transparent, centered Self shield as app icon (Unraid) and browser tab icon (favicon) instead of the dark square.
- 🇩🇪 Transparentes, zentriertes Self-Schild als App-Symbol (Unraid) und Tab-Symbol im Browser (Favicon) statt des dunklen Quadrats.

## 0.6.0 · Dec 2026 🔒
- 🇬🇧 **SelfStore users are separate** from browser friends: created only on the SelfStore page, no browser login, each device gets a 256-bit key that nobody knows or can change. **Share links:** permanent option, own password (min. 6 characters) at creation and changeable later, picture previews on the download page. **Folders** can get a size limit.
- 🇩🇪 **SelfStore-Nutzer sind getrennt** von den Browser-Freunden: nur auf der SelfStore-Seite angelegt, kein Browser-Login, jedes Gerät bekommt einen 256-Bit-Schlüssel, den niemand kennt oder ändern kann. **Teilen-Links:** Option „dauerhaft", eigenes Passwort (mind. 6 Zeichen) beim Erstellen und später änderbar, Bild-Vorschau auf der Download-Seite. **Ordner** lassen sich in der Größe begrenzen.

## 0.5.0 · Dec 2026 🔒
- 🇬🇧 **Simpler admin:** overview dashboard (numbers, storage, to-dos, quick actions, recent activity) and one menu entry per area – Overview, Folders, Friends, Share links, SelfStore – with short hint texts everywhere. **Share links with up to 20 files**, download one by one or all as ZIP, upload progress bar and drag & drop. **Settings page** for the upload limit and link defaults. **Lighter:** Starlette instead of FastAPI, libraries loaded on demand, fewer threads – about 40 MB RAM. Security: resuming a download can no longer be used to fetch a one-time link again.
- 🇩🇪 **Einfachere Verwaltung:** Übersicht mit Statistik (Zahlen, Speicher, To-dos, Schnellaktionen, letzte Aktivität) und ein Menüpunkt pro Bereich – Übersicht, Ordner, Freunde, Teilen-Links, SelfStore – überall mit kurzen Hinweistexten. **Teilen-Links mit bis zu 20 Dateien**, einzeln oder alle als ZIP laden, Fortschrittsbalken und Drag & Drop beim Hochladen. **Einstellungsseite** für Upload-Grenze und Link-Vorgaben. **Sparsamer:** Starlette statt FastAPI, Bibliotheken erst bei Bedarf, weniger Threads – rund 40 MB RAM. Sicherheit: Über das Fortsetzen eines Downloads lässt sich ein Einmal-Link nicht mehr erneut laden.

## 0.4.1 · Dec 2026
- 🇬🇧 Clearer admin: top navigation (Overview / Share links) and a settings menu (gear) with two-step sign-in, admin password, language and sign-out. Share links as cards: link and password can be copied any time (password stored encrypted), copy buttons now also work over plain http in the home network.
- 🇩🇪 Übersichtlichere Verwaltung: Navigation oben (Übersicht / Teilen-Links) und ein Einstellungs-Menü (Zahnrad) mit 2-Wege-Anmeldung, Verwalter-Passwort, Sprache und Abmelden. Teilen-Links als Karten: Link und Passwort jederzeit kopierbar (Passwort verschlüsselt gespeichert), Kopieren funktioniert jetzt auch per http im Heimnetz.

## 0.4.0 · Dec 2026
- 🇬🇧 **Share links:** upload a file in the admin page and get a link + password with expiry (1 h – 30 days) and a download limit (once, 5×, unlimited); files are deleted automatically when the link expires or is used up; links can be revoked any time.
- 🇩🇪 **Teilen-Links:** in der Verwaltung eine Datei hochladen und Link + Passwort mit Ablauf (1 Stunde – 30 Tage) und Download-Grenze (1×, 5×, unbegrenzt) bekommen; die Datei wird bei Ablauf oder nach dem letzten Download automatisch gelöscht; Links lassen sich jederzeit zurückziehen.

## 0.3.0 · Dec 2026 🔒
- 🇬🇧 **Two-step sign-in (TOTP) for the admin** with recovery codes. Security update: attempts are counted before checking (parallel requests can no longer outrun the lockout), request bodies are size-limited, admin sessions expire after 12 h and end everywhere on logout or 2FA changes, device secrets checked in constant time, fail-closed privilege drop. New minimal Chainguard base image (0 known vulnerabilities), Python 3.15, all packages locked.
- 🇩🇪 **2-Wege-Anmeldung (TOTP) für die Verwaltung** mit Notfall-Codes. Sicherheits-Update: Versuche werden vor dem Prüfen gezählt (parallele Anfragen überholen die Sperre nicht mehr), Anfragegröße begrenzt, Verwaltungs-Sitzungen laufen nach 12 h ab und enden überall beim Abmelden oder bei 2FA-Änderungen, Geräte-Passwörter in konstanter Zeit geprüft, Rechteabgabe bricht im Fehlerfall ab. Neues minimales Chainguard-Basisimage (0 bekannte Lücken), Python 3.15, alle Pakete eingefroren.

## 0.2.0 · Dec 2026
- 🇬🇧 **Connect a device by code:** type the code shown in SelfStore (“Add via web”) into the admin page – SelfFile creates a per-device password and delivers it end-to-end encrypted; devices are listed per friend and can be removed one by one (max. 5 per friend).
- 🇩🇪 **Gerät per Code verbinden:** den Code aus SelfStore („Per Web hinzufügen“) in der Verwaltung eintippen – SelfFile legt ein eigenes Geräte-Passwort an und übergibt es Ende-zu-Ende verschlüsselt; Geräte stehen beim Freund und lassen sich einzeln entfernen (max. 5 pro Freund).

## 0.1.0 · Dec 2026
- 🇬🇧 First version: download-only public port with one login per friend (browser login or HTTP Basic for SelfStore), separate home-network admin port for folders, uploads and friends, lockout against password guessing, 12 languages.
- 🇩🇪 Erste Version: öffentlicher Port nur zum Herunterladen mit einem Login pro Freund (Browser-Anmeldung oder HTTP Basic für SelfStore), eigener Verwaltungs-Port im Heimnetz für Ordner, Uploads und Freunde, Sperre gegen Passwort-Raten, 12 Sprachen.

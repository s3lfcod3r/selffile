# 📰 Changelog

Newest version first. / Neueste Version zuerst.

---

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

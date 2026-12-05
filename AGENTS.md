# AGENTS.md — selffile

Kurze Orientierung. Zum Finden: `rg -n "BEGRIFF"`.

- Stack: Python 3.15, Starlette (+ kleiner Routen-Aufsatz `app/micro.py`; bewusst KEIN FastAPI/pydantic wegen RAM),
  Jinja2, SQLite. Zwei Apps in einem Prozess (`app/main.py`): `app/public.py` (Port 8094, nur Ausliefern) und
  `app/admin.py` (Port 8095, nur Heimnetz) = `admin_auth.py` (Anmelden/2FA) + `admin_pages.py` (Seiten).
- Sicherheit zentral in `app/security.py` (Passwörter, Sitzungen, Sperre, Pfade).
- Alle sichtbaren Texte in `app/i18n.py` + `app/i18n_pages.py`, immer 12 Sprachen (de, en, fr, it, es, pt, nl, pl, cs, da, sv, fi).
- Design: `app/static/css/tokens.css` + `components.css` aus dem Self-Brand-Kit, eigenes CSS nur in `app.css`, nur `var(--self-*)`.
- Tests: `pip install -r requirements-dev.txt && python -m pytest -q`.
- Version an zwei Stellen: `app/config.py` (`VERSION`) und Badge in `README.md`; Eintrag oben in `CHANGELOG.md`.

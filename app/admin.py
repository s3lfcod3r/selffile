"""Verwaltung (eigener Port, nur Heimnetz/VPN). Baut die App aus zwei Teilen
zusammen: Anmelden/Sicherheit (admin_auth) und die Seiten (admin_pages)."""
from starlette.staticfiles import StaticFiles

from . import admin_auth, admin_pages, links, web
from .admin_auth import AdminHostGuard  # noqa: F401  (fuer Tests/Importe)
from .micro import App

# Fuer bestehende Aufrufe/Tests weiter erreichbar.
MAX_DEVICES = admin_pages.MAX_DEVICES
TFA_LIMIT = admin_auth.TFA_LIMIT
_tfa_fails = admin_auth._tfa_fails


def create_app() -> App:
    app = App()
    web.harden(app, big_paths=r"^(/folders/[a-z0-9-]+/upload|/links)$", big_limit_mb=links.max_upload_mb)
    app.add_middleware(admin_auth.AdminHostGuard)
    app.mount("/_static", StaticFiles(directory=web.STATIC_DIR), name="static")
    admin_auth.register(app, admin_pages.dashboard)
    admin_pages.register(app)
    return app

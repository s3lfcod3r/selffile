"""Startet beide Seiten in einem Prozess: oeffentlich und Verwaltung."""
import asyncio
import logging

import uvicorn

from . import admin, admin_auth, config, db, links, public, security


def build_servers() -> list[uvicorn.Server]:
    servers = []
    for app, port in ((public.create_app(), config.PUBLIC_PORT), (admin.create_app(), config.ADMIN_PORT)):
        cfg = uvicorn.Config(app, host="0.0.0.0", port=port, proxy_headers=False,
                             server_header=False, access_log=False, log_level="info")
        servers.append(uvicorn.Server(cfg))
    return servers


CLEANUP_EVERY = 300  # Sekunden


async def _cleanup_loop() -> None:
    """Abgelaufene/aufgebrauchte Teilen-Links samt Datei regelmaessig loeschen."""
    log = logging.getLogger("selffile")
    while True:
        try:
            n = await asyncio.to_thread(links.cleanup)
            if n:
                log.info("Teilen-Links aufgeraeumt: %s", n)
        except Exception:
            log.exception("Aufraeumen der Teilen-Links fehlgeschlagen")
        await asyncio.sleep(CLEANUP_EVERY)


THREADS = 8  # Standard waeren 40 - fuer ein paar Freunde reichen 8 locker


async def _serve() -> None:
    import anyio.to_thread
    anyio.to_thread.current_default_thread_limiter().total_tokens = THREADS
    cleaner = asyncio.create_task(_cleanup_loop())
    try:
        await asyncio.gather(*(s.serve() for s in build_servers()))
    finally:
        cleaner.cancel()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    db.connect()
    security.init_secret()  # einmal beim Start anlegen, nie im Wettlauf zweier Anfragen
    links.migrate_single_files()
    logging.getLogger("selffile").info(
        "%s %s: oeffentlich :%s, Verwaltung :%s", config.APP_NAME, config.VERSION,
        config.PUBLIC_PORT, config.ADMIN_PORT)
    admin_auth.announce_setup_code()
    asyncio.run(_serve())


if __name__ == "__main__":
    main()

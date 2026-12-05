"""Start im Container: Rechte abgeben, dann die Anwendung starten.

Uebernommen aus SelfMediaHub. Der Container startet als root, uebereignet
/data an PUID:PGID (Unraid-Standard 99:100) und laeuft danach unprivilegiert.
"""
import logging
import os

logger = logging.getLogger("selffile")


def _own_data_dir(path: str, uid: int, gid: int) -> None:
    os.makedirs(path, exist_ok=True)
    tmp = os.environ.get("TMPDIR")
    if tmp:
        os.makedirs(tmp, exist_ok=True)
    os.lchown(path, uid, gid)
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            try:
                # lchown: Verknuepfungen nie verfolgen (kein Umbiegen auf fremde Dateien).
                os.lchown(os.path.join(root, name), uid, gid)
            except OSError:
                pass


def drop_privileges() -> None:
    if not hasattr(os, "setuid") or os.getuid() != 0:
        return
    uid = int(os.environ.get("PUID", "99"))
    gid = int(os.environ.get("PGID", "100"))
    if uid == 0:
        logger.error("PUID=0 ist nicht erlaubt - SelfFile laeuft nie als root.")
        raise SystemExit(1)
    try:
        _own_data_dir(os.environ.get("DATA_DIR", "/data"), uid, gid)
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
        logger.info("Rechte abgegeben: laufe als %s:%s.", uid, gid)
    except OSError:
        # Lieber gar nicht starten als mit root-Rechten erreichbar sein.
        logger.exception("Rechtewechsel auf %s:%s fehlgeschlagen - Abbruch.", uid, gid)
        raise SystemExit(1)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    drop_privileges()
    os.umask(0o077)
    from .main import main

    main()

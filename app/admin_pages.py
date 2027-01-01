"""Verwaltung, Teil 2: Uebersicht, Ordner, Freunde, Teilen-Links, SelfStore,
Einstellungen. Jede Seite hat einen eigenen Menuepunkt."""
import os
import shutil
import sqlite3
import time
import uuid
from urllib.parse import quote

from starlette.concurrency import run_in_threadpool
from starlette.responses import FileResponse, Response

from . import config, db, links, pairing, security, server_files, web
from .admin_auth import admin_session, back, ctx, read_form

MAX_DEVICES = 5  # pro Freund
MAX_FOLDER_FILES = 200  # Dateien pro Upload in einen Ordner


# --- Hilfen -----------------------------------------------------------------

def _dir_size(path: str) -> tuple[int, int]:
    """(Anzahl Dateien, Bytes) unterhalb von path."""
    count = total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
                count += 1
            except OSError:
                pass
    return count, total


def _has_catalog(share_name: str) -> bool:
    return os.path.isfile(os.path.join(security.share_dir(share_name), "catalog.json"))


def _shares_overview():
    out = []
    users = db.list_users()
    for s in db.list_shares():
        files = web.list_files(s["name"])
        used = sum(f["size"] for f in files)
        quota = s["quota_mb"] * 1024 * 1024
        out.append({"row": s, "count": len(files), "bytes": used, "quota": quota,
                    "pct": min(100, round(100 * used / quota)) if quota else None,
                    "has_catalog": _has_catalog(s["name"]),
                    "friends": [u["name"] for u in users if s["id"] in db.user_share_ids(u["id"])]})
    return out


def _friends():
    return [{"row": u, "share_ids": db.user_share_ids(u["id"])} for u in db.list_users("friend")]


def _quota(form) -> int:
    v = str(form.get("quota_mb", "") or "0").strip()
    return int(v) if v.isascii() and v.isdigit() and len(v) <= 7 else 0


async def _save_uploads(items, target_dir: str, name_for, limit_bytes: int):
    """Hochgeladene Dateien sicher speichern. name_for(index, sauberer_name)
    liefert den Zielpfad. Rueckgabe: (Liste (name, groesse), fehler_schluessel|None)."""
    saved, error, total = [], None, 0
    os.makedirs(target_dir, exist_ok=True)
    for i, item in enumerate(items):
        fname = security.clean_filename(getattr(item, "filename", None))
        if not fname:
            error = "adm.err_file"
            continue
        dest = name_for(len(saved), fname)
        if not dest:
            error = "adm.err_file"
            continue
        tmp = os.path.join(target_dir, f".upload-{uuid.uuid4().hex}.part")
        written = 0
        try:
            out = await run_in_threadpool(open, tmp, "wb")
            try:
                while chunk := await item.read(1024 * 1024):
                    written += len(chunk)
                    total += len(chunk)
                    if total > limit_bytes:
                        break
                    await run_in_threadpool(out.write, chunk)
            finally:
                await run_in_threadpool(out.close)
            if total > limit_bytes:
                return saved, "adm.err_too_big"
            await run_in_threadpool(os.replace, tmp, dest)
        finally:
            # Halbe Datei nie liegen lassen (Platte voll, Abbruch, zu gross ...).
            if os.path.exists(tmp):
                os.remove(tmp)
        saved.append((fname, written))
    return saved, error


def _id(value) -> int | None:
    v = str(value or "")
    return int(v) if v.isascii() and v.isdigit() and len(v) <= 9 else None


def _pack_gb() -> str:
    return f"{config.PACK_LIMIT_MB / 1024:g}"


LINK_PW_MIN = 6


def _link_pw_ok(pw: str) -> bool:
    """Eigenes Link-Passwort: mind. 6 Zeichen, druckbar. Raten bleibt trotzdem
    aussichtslos: 10 Fehlversuche je Adresse sperren, 20 verbrennen den Link."""
    return LINK_PW_MIN <= len(pw) <= 128 and pw.isprintable()


def _length_ok(request) -> bool:
    length = request.headers.get("content-length")
    return bool(length and length.isascii() and length.isdigit())


async def _new_link(form) -> tuple[int | None, str]:
    """Link mit den Angaben aus dem Formular anlegen (noch ohne Inhalt).
    Rueckgabe (id, notiz); id None = eigenes Passwort ungueltig."""
    valid = str(form.get("valid", ""))
    valid = valid if valid in links.VALIDITY else links.default_valid()
    max_dl = links.MAX_DL.get(str(form.get("max", "")), links.MAX_DL[links.default_max()])
    note = str(form.get("note", "")).strip()[:80]
    own = str(form.get("password", "")).strip()
    if own and not _link_pw_ok(own):
        return None, note
    password = own or security.generate_password()
    # Eigene (merkbare) Passwoerter langsam hashen, Zufallspasswoerter schnell.
    pw_hash = (await run_in_threadpool(security.hash_password_limited, password) if own
               else security.hash_device_secret(password))
    link_id = db.create_link(links.new_token(), "", 0, pw_hash, note,
                             links.expires_for(valid, int(time.time())), max_dl, security.seal(password))
    return link_id, note


# --- Seiten ------------------------------------------------------------------

def dashboard(request):
    now = int(time.time())
    shares = _shares_overview()
    friends = db.list_users("friend")
    all_links = db.list_links()
    active_links = [l for l in all_links if links.is_usable(l)]
    link_files, link_bytes = _dir_size(links.links_dir())
    try:
        du = shutil.disk_usage(config.DATA_DIR)
        disk = {"free": du.free, "total": du.total, "used_pct": round(100 * (du.total - du.free) / du.total)}
    except OSError:
        disk = None
    adm = db.get_admin()
    todo = []
    if not (adm and adm["totp_secret"]):
        todo.append(("dash.todo_2fa", "/_2fa"))
    if not config.PUBLIC_URL.startswith("https://"):
        todo.append(("dash.todo_url", None))
    if not shares:
        todo.append(("dash.todo_folder", "/folders"))
    if not friends and not db.list_users("store"):
        todo.append(("dash.todo_friend", "/friends"))
    c = ctx(request, "home")
    c.update({
        "stats": {
            "friends": len(friends),
            "friends_blocked": sum(1 for u in friends if not u["enabled"]),
            "devices": db.count_devices(),
            "store_users": len(db.list_users("store")),
            "folders": len(shares),
            "files": sum(s["count"] for s in shares),
            "files_bytes": sum(s["bytes"] for s in shares),
            "links": len(active_links),
            "link_bytes": link_bytes,
            "opened_7d": db.count_events_since("link_opened", now - 7 * 86400),
            "downloads_total": sum(l["downloads"] for l in all_links),
        },
        "disk": disk,
        "todo": todo,
        "events": db.recent_events(12),
        "expiring": sorted(active_links, key=lambda l: l["expires_at"])[:3],
    })
    return web.render(request, "admin_dashboard.html", c)


def register(app) -> None:
    def guard(request):
        return admin_session(request) is not None

    # --- Ordner ---------------------------------------------------------------

    @app.get("/folders")
    def folders_page(request):
        if not guard(request):
            return back("/")
        c = ctx(request, "folders")
        c["shares"] = _shares_overview()
        return web.render(request, "admin_folders.html", c)

    @app.post("/folders")
    async def create_folder(request):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/folders")
        if err:
            return err
        name = str(form.get("name", "")).strip().lower()
        if not db.SHARE_RE.match(name):
            return back("/folders", "adm.err_name")
        try:
            db.create_share(name, _quota(form))
        except sqlite3.IntegrityError:
            return back("/folders", "adm.err_exists")
        os.makedirs(security.share_dir(name), exist_ok=True)
        db.log_event("folder_created", name)
        return back(f"/folders/{name}", "adm.done")

    def _share_or_none(name: str):
        return db.get_share(name) if db.SHARE_RE.match(name) else None

    @app.get("/folders/{name}")
    def folder(request, name):
        if not guard(request):
            return back("/")
        share = _share_or_none(name)
        if not share:
            return back("/folders")
        files = web.list_files(name)
        c = ctx(request, "folders")
        total = sum(f["size"] for f in files)
        quota = share["quota_mb"] * 1024 * 1024
        c.update({"share": share, "files": files, "total": total, "quota": quota,
                  "pct": min(100, round(100 * total / quota)) if quota else None,
                  "has_catalog": any(f["name"] == "catalog.json" for f in files),
                  "max_mb": links.max_upload_mb(),
                  "friends": [u["name"] for u in db.list_users() if share["id"] in db.user_share_ids(u["id"])]})
        return web.render(request, "admin_folder.html", c)

    @app.post("/folders/{name}/quota")
    async def folder_quota(request, name):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, f"/folders/{name}")
        if err:
            return err
        share = _share_or_none(name)
        if share:
            db.set_share_quota(share["id"], _quota(form))
        return back(f"/folders/{name}", "adm.saved")

    @app.post("/folders/{name}/delete")
    async def delete_folder(request, name):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/folders")
        if err:
            return err
        share = _share_or_none(name)
        if share:
            db.delete_share(share["id"])
            await run_in_threadpool(shutil.rmtree, security.share_dir(name), True)
            security.basic_cache_clear()
            db.log_event("folder_deleted", name)
        return back("/folders", "adm.done")

    @app.post("/folders/{name}/upload")
    async def upload(request, name):
        if not guard(request):
            return back("/")
        share = _share_or_none(name)
        if not share:
            return back("/folders")
        if not _length_ok(request):
            return back(f"/folders/{name}", "adm.err_too_big")
        form, err = await read_form(request, f"/folders/{name}", max_files=MAX_FOLDER_FILES)
        if err:
            return err
        items = [i for i in form.getlist("files") if hasattr(i, "filename")]
        limit = links.max_upload_mb() * 1024 * 1024
        quota_err = None
        if share["quota_mb"]:
            # Ordner-Grenze: nur noch so viel, wie in den Ordner passt.
            room = share["quota_mb"] * 1024 * 1024 - sum(f["size"] for f in web.list_files(name))
            if room <= 0:
                return back(f"/folders/{name}", "folders.err_quota")
            if room < limit:
                limit, quota_err = room, "folders.err_quota"
        saved, error = await _save_uploads(
            items, security.share_dir(name), lambda _i, fname: security.file_path(name, fname), limit)
        if error == "adm.err_too_big" and quota_err:
            error = quota_err
        for fname, _size in saved:
            db.log_event("file_uploaded", f"{name}/{fname}")
        return back(f"/folders/{name}", error or "adm.done")

    @app.get("/folders/{name}/files/{filename}")
    def admin_download(request, name, filename):
        if not guard(request) or not _share_or_none(name):
            return Response("Not found", status_code=404)
        path = security.file_path(name, filename)
        if not path or not os.path.isfile(path):
            return Response("Not found", status_code=404)
        return FileResponse(path, media_type="application/octet-stream", filename=filename)

    @app.post("/folders/{name}/files/{filename}/delete")
    async def delete_file(request, name, filename):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, f"/folders/{name}")
        if err:
            return err
        if _share_or_none(name):
            path = security.file_path(name, filename)
            if path and os.path.isfile(path):
                os.remove(path)
                db.log_event("file_deleted", f"{name}/{filename}")
        return back(f"/folders/{name}", "adm.done")

    # --- Freunde --------------------------------------------------------------

    def _friends_page(request, extra=None):
        c = ctx(request, "friends")
        c.update({"shares": _shares_overview(), "users": _friends()})
        c.update(extra or {})
        return web.render(request, "admin_friends.html", c)

    @app.get("/friends")
    def friends_page(request):
        if not guard(request):
            return back("/")
        return _friends_page(request)

    def _user_or_none(user_id: str):
        uid = _id(user_id)
        return db.get_user(uid) if uid is not None else None

    def _valid_share_ids(form) -> set[int]:
        wanted = {_id(s) for s in form.getlist("shares")} - {None}
        return wanted & {s["id"] for s in db.list_shares()}

    @app.post("/friends")
    async def create_friend(request):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/friends")
        if err:
            return err
        name = str(form.get("name", "")).strip()
        if not db.USER_RE.match(name):
            return back("/friends", "adm.err_name")
        if db.get_user_by_name(name):
            return back("/friends", "adm.err_exists")
        pw = security.generate_password()
        uid = db.create_user(name, await run_in_threadpool(security.hash_password_limited, pw))
        db.set_user_shares(uid, _valid_share_ids(form))
        db.log_event("friend_created", name)
        return _friends_page(request, {"new_password": {"name": name, "password": pw}})

    @app.post("/friends/{user_id}/access")
    async def friend_access(request, user_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/friends")
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            db.set_user_shares(user["id"], _valid_share_ids(form))
        return back("/friends", "adm.saved")

    @app.post("/friends/{user_id}/toggle")
    async def friend_toggle(request, user_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/friends")
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            db.set_user_enabled(user["id"], not user["enabled"])
            security.basic_cache_clear()
            db.log_event("friend_blocked" if user["enabled"] else "friend_unblocked", user["name"])
        return back("/selfstore" if user and user["kind"] == "store" else "/friends", "adm.done")

    @app.post("/friends/{user_id}/password")
    async def friend_password(request, user_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/friends")
        if err:
            return err
        user = _user_or_none(user_id)
        if not user or user["kind"] != "friend":
            return back("/friends")
        pw = security.generate_password()
        db.set_user_password(user["id"], await run_in_threadpool(security.hash_password_limited, pw))
        security.basic_cache_clear()
        db.log_event("friend_password", user["name"])
        return _friends_page(request, {"new_password": {"name": user["name"], "password": pw}})

    @app.post("/friends/{user_id}/delete")
    async def friend_delete(request, user_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/friends")
        if err:
            return err
        user = _user_or_none(user_id)
        if user:
            db.delete_user(user["id"])
            security.basic_cache_clear()
            db.log_event("friend_deleted", user["name"])
        return back("/selfstore" if user and user["kind"] == "store" else "/friends", "adm.done")

    # --- SelfStore: Geraete per Code verbinden --------------------------------

    @app.get("/selfstore")
    def selfstore_page(request):
        if not guard(request):
            return back("/")
        c = ctx(request, "selfstore")
        shares = _shares_overview()
        store_users = [{"row": u, "devices": db.list_devices(u["id"]),
                        "shares": [s["row"]["name"] for s in shares if s["row"]["id"] in db.user_share_ids(u["id"])]}
                       for u in db.list_users("store")]
        c.update({"shares": shares, "catalog_shares": [s for s in shares if s["has_catalog"]],
                  "store_users": store_users, "max_devices": MAX_DEVICES})
        return web.render(request, "admin_selfstore.html", c)

    @app.post("/pair")
    async def pair(request):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/selfstore")
        if err:
            return err
        parts = pairing.split_code(str(form.get("code", "")))
        if not parts:
            return back("/selfstore", "pair.err_code")
        if not config.PUBLIC_URL.startswith("https://"):
            return back("/selfstore", "pair.err_url")
        share_id = str(form.get("share", ""))
        share = next((s for s in db.list_shares() if str(s["id"]) == share_id), None)
        if not share or not _has_catalog(share["name"]):
            return back("/selfstore", "pair.err_folder")
        label = str(form.get("device", "")).strip()[:40] or "SelfStore"
        friend = str(form.get("friend", ""))
        created_user = None
        if friend == "new":
            name = str(form.get("new_name", "")).strip()
            if not db.USER_RE.match(name):
                return back("/selfstore", "adm.err_name")
            if db.get_user_by_name(name):
                return back("/selfstore", "adm.err_exists")
            try:
                # Kein Browser-Login: Konto-Passwort ist absichtlich ungueltig.
                created_user = db.create_user(name, security.NO_LOGIN, kind="store")
            except sqlite3.IntegrityError:
                return back("/selfstore", "adm.err_exists")
            user = db.get_user(created_user)
        else:
            user = _user_or_none(friend)
            if not user or user["kind"] != "store":
                return back("/selfstore", "adm.err_name")
            if len(db.list_devices(user["id"])) >= MAX_DEVICES:
                return back("/selfstore", "pair.err_devices")
        dev_pw = security.generate_device_secret()
        dev_id = db.create_device(user["id"], label, security.hash_device_secret(dev_pw))
        payload = {"url": f"{config.PUBLIC_URL}/{share['name']}/catalog.json",
                   "user": user["name"], "pw": dev_pw, "label": f"{config.APP_NAME} · {share['name']}"}
        try:
            await run_in_threadpool(pairing.send, parts[0], parts[1], payload)
        except pairing.PairError:
            db.delete_device(dev_id)
            if created_user:
                db.delete_user(created_user)
            return back("/selfstore", "pair.err_send")
        db.set_user_shares(user["id"], db.user_share_ids(user["id"]) | {share["id"]})
        db.log_event("device_paired", f"{user['name']} · {label}")
        return back("/selfstore", "pair.ok")

    @app.post("/devices/{device_id}/delete")
    async def device_delete(request, device_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/selfstore")
        if err:
            return err
        if _id(device_id) is not None:
            dev = db.get_device(_id(device_id))
            if dev:
                db.delete_device(dev["id"])
                security.basic_cache_clear()
                db.log_event("device_removed", dev["label"])
        dest = str(form.get("back", "/selfstore"))
        return back(dest if dest in ("/selfstore", "/friends") else "/selfstore", "adm.done")

    # --- Teilen-Links -----------------------------------------------------------

    @app.get("/links")
    def links_page(request):
        if not guard(request):
            return back("/")
        links.cleanup()
        rows = []
        for link in db.list_links():
            url = f"{config.PUBLIC_URL}/s/{link['token']}"
            pw = security.unseal(link["pw_sealed"])
            rows.append({"row": link, "usable": links.is_usable(link), "locked": links.is_locked(link),
                         "url": url, "pw": pw,
                         "files": db.link_files(link["id"]), "url_pw": f"{url}#pw={pw}" if pw else None})
        c = ctx(request, "links")
        c.update({"links": rows, "new_id": _id(request.query_params.get("new")),
                  "max_mb": links.max_upload_mb(), "max_files": links.MAX_FILES,
                  "has_server": server_files.available(), "pack_gb": _pack_gb(),
                  "default_valid": links.default_valid(), "default_max": links.default_max(),
                  "has_url": config.PUBLIC_URL.startswith("https://")})
        return web.render(request, "admin_links.html", c)

    @app.post("/links")
    async def link_create(request):
        if not guard(request):
            return back("/")
        if not _length_ok(request):
            return back("/links", "adm.err_too_big")
        form, err = await read_form(request, "/links")
        if err:
            return err
        items = [i for i in form.getlist("files") if hasattr(i, "filename") and i.filename]
        if not items:
            return back("/links", "links.err_file")
        if len(items) > links.MAX_FILES:
            return back("/links", "links.err_count")
        link_id, note = await _new_link(form)
        if link_id is None:
            return back("/links", "links.err_pw")
        target = links.link_dir(link_id)
        saved, error = await _save_uploads(items, target, lambda i, _f: links.file_path(link_id, i),
                                           links.max_upload_mb() * 1024 * 1024)
        if error or not saved:
            links.remove(link_id)
            return back("/links", error or "links.err_file")
        for i, (fname, size) in enumerate(saved):
            db.add_link_file(link_id, i, fname, size)
        title = saved[0][0] if len(saved) == 1 else f"{saved[0][0]} +{len(saved) - 1}"
        db.set_link_meta(link_id, title, sum(sz for _n, sz in saved))
        db.log_event("link_created", note or title)
        return back("/links", f"links.ok&new={link_id}")

    # --- Vom Server teilen (ohne Hochladen) ---

    def _server_url(rel: str) -> str:
        return f"/links/server?p={quote(rel)}" if rel else "/links/server"

    @app.get("/links/server")
    def server_page(request):
        if not guard(request):
            return back("/")
        rel = request.query_params.get("p", "")
        entries = server_files.list_dir(rel)
        if entries is None:
            return back("/links" if not rel else "/links/server", "links.srv_err_path")
        parts = rel.split("/") if rel else []
        c = ctx(request, "links")
        c.update({"rel": rel, "entries": entries, "pack_gb": _pack_gb(),
                  "crumbs": [{"name": p, "rel": "/".join(parts[:i + 1])} for i, p in enumerate(parts)],
                  "default_valid": links.default_valid(), "default_max": links.default_max(),
                  "has_url": config.PUBLIC_URL.startswith("https://")})
        return web.render(request, "admin_server.html", c)

    @app.post("/links/server")
    async def server_link_create(request):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/links/server")
        if err:
            return err
        rel, here = str(form.get("path", "")), _server_url(str(form.get("dir", "")))
        try:
            kind, name, size = await run_in_threadpool(server_files.inspect, rel)
        except server_files.ShareError as e:
            return back(here, e.key)
        link_id, note = await _new_link(form)
        if link_id is None:
            return back(here, "links.err_pw")
        db.set_link_source(link_id, rel, kind)
        db.add_link_file(link_id, 0, name, size)
        db.set_link_meta(link_id, name, size)
        db.log_event("link_created", note or name)
        return back("/links", f"links.ok&new={link_id}")

    @app.post("/links/{link_id}/password")
    async def link_password(request, link_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/links")
        if err:
            return err
        link = db.get_link(_id(link_id)) if _id(link_id) is not None else None
        if not link:
            return back("/links")
        own = str(form.get("password", "")).strip()
        if own and not _link_pw_ok(own):
            return back("/links", "links.err_pw")
        pw = own or security.generate_password()
        pw_hash = (await run_in_threadpool(security.hash_password_limited, pw) if own
                   else security.hash_device_secret(pw))
        # Neues Passwort: alte Freischaltungen (Cookies) werden damit ungueltig.
        db.set_link_password(link["id"], pw_hash, security.seal(pw))
        db.log_event("link_password", link["note"] or link["filename"])
        return back("/links", f"links.pw_changed&new={link['id']}")

    @app.post("/links/{link_id}/delete")
    async def link_delete(request, link_id):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/links")
        if err:
            return err
        if _id(link_id) is not None:
            link = db.get_link(_id(link_id))
            if link:
                links.remove(link["id"])
                db.log_event("link_revoked", link["note"] or link["filename"])
        return back("/links", "adm.done")

    # --- Einstellungen ----------------------------------------------------------

    @app.get("/settings")
    def settings_page(request):
        if not guard(request):
            return back("/")
        c = ctx(request, "settings")
        try:
            du = shutil.disk_usage(config.DATA_DIR)
            c["disk_free_mb"] = du.free // (1024 * 1024)
        except OSError:
            c["disk_free_mb"] = None
        c.update({"max_mb": links.max_upload_mb(), "default_valid": links.default_valid(),
                  "default_max": links.default_max()})
        return web.render(request, "admin_settings.html", c)

    @app.post("/settings")
    async def settings_save(request):
        if not guard(request):
            return back("/")
        form, err = await read_form(request, "/settings")
        if err:
            return err
        mb = str(form.get("max_upload_mb", "")).strip()
        if mb.isascii() and mb.isdigit() and len(mb) <= 6 and 1 <= int(mb) <= 102400:
            db.set_setting("max_upload_mb", str(int(mb)))
        if str(form.get("link_valid", "")) in links.VALIDITY:
            db.set_setting("link_valid", str(form.get("link_valid")))
        if str(form.get("link_max", "")) in links.MAX_DL:
            db.set_setting("link_max", str(form.get("link_max")))
        db.log_event("settings")
        return back("/settings", "adm.saved")

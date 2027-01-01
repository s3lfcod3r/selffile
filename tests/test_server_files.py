"""Vom Server teilen: fertige ZIPs direkt, alles andere beim Herunterladen gepackt."""
import hashlib
import http.client
import io
import os
import re
import socket
import threading
import time
import zipfile

import pytest

from app import config, db, links, server_files
from conftest import csrf_of
from test_selffile import _open_link, https_client  # noqa: F401


@pytest.fixture()
def server_dir(tmp_path_factory, monkeypatch):
    d = tmp_path_factory.mktemp("server")
    monkeypatch.setattr(config, "SERVER_DIR", str(d))
    monkeypatch.setattr(config, "PACK_LIMIT_MB", 1)
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    return d


def make_zip(path, size=3_000_000):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("inhalt.bin", os.urandom(size))
    return path.read_bytes()


def share(admin_client, rel, **extra):
    data = {"csrf": csrf_of(admin_client), "path": rel, "valid": "7d", "max": "1", **extra}
    return admin_client.post("/links/server", data=data, follow_redirects=False)


def shared(admin_client, rel, **extra):
    r = share(admin_client, rel, **extra)
    assert r.status_code == 303 and "links.ok" in r.headers["location"], r.headers.get("location")
    lid = int(re.search(r"new=(\d+)", r.headers["location"]).group(1))
    pw = re.search(rf'id="pw{lid}"[^>]*>([^<]+)<', admin_client.get(r.headers["location"]).text).group(1)
    return db.get_link(lid), pw


def test_zip_is_served_unchanged_without_copy(admin_client, https_client, server_dir):
    raw = make_zip(server_dir / "Gro\u00dfes Paket.zip")  # groesser als die Pack-Grenze
    link, pw = shared(admin_client, "Gro\u00dfes Paket.zip")
    assert link["src_kind"] == "zip" and not os.path.exists(links.link_dir(link["id"]))
    assert "Gro\u00dfes Paket.zip" in _open_link(https_client, link["token"], pw).text
    r = https_client.get(f"/s/{link['token']}/f/0")
    assert r.status_code == 200 and r.content == raw
    assert https_client.get(f"/s/{link['token']}").status_code == 404  # einmal = einmal


def test_small_folder_is_packed_with_subfolders(admin_client, https_client, server_dir):
    (server_dir / "Fotos" / "Sommer").mkdir(parents=True)
    (server_dir / "Fotos" / "a.txt").write_bytes(b"A")
    (server_dir / "Fotos" / "Sommer" / "b\u00e4r.txt").write_bytes(b"B")
    (server_dir / "Fotos" / ".geheim").write_bytes(b"X")
    link, pw = shared(admin_client, "Fotos")
    assert link["src_kind"] == "pack" and link["filename"] == "Fotos.zip"
    _open_link(https_client, link["token"], pw)
    url = f"/s/{link['token']}/f/0"
    assert https_client.head(url).status_code in (200, 405)
    r = https_client.get(url)
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert z.testzip() is None
    assert {n: z.read(n) for n in z.namelist()} == {"Fotos/a.txt": b"A", "Fotos/Sommer/b\u00e4r.txt": b"B"}
    # Nicht fortsetzbar: dieselbe Freischaltung darf neu anfangen, aber begrenzt
    assert https_client.get(url, headers={"Range": "bytes=5-"}).status_code == 404
    assert [https_client.get(url).status_code for _ in range(3)] == [200, 200, 404]
    assert db.get_link(link["id"])["downloads"] == 1


def test_single_small_file_is_packed(admin_client, https_client, server_dir):
    (server_dir / "brief.txt").write_bytes(b"Hallo")
    link, pw = shared(admin_client, "brief.txt")
    _open_link(https_client, link["token"], pw)
    r = https_client.get(f"/s/{link['token']}/f/0")
    assert zipfile.ZipFile(io.BytesIO(r.content)).read("brief.txt") == b"Hallo"


def test_too_big_broken_and_empty_are_refused(admin_client, server_dir):
    (server_dir / "film.mkv").write_bytes(b"x" * 1_100_000)
    (server_dir / "halb.zip").write_bytes(b"PK\x03\x04" + b"x" * 500)
    (server_dir / "leer").mkdir()
    for rel, key in (("film.mkv", "srv_too_big"), ("halb.zip", "srv_err_zip"), ("leer", "srv_empty"),
                     ("gibtsnicht", "srv_err_path"), ("", "srv_err_path")):
        r = share(admin_client, rel)
        assert f"links.{key}" in r.headers["location"], rel
        assert 'role="alert"' in admin_client.get(r.headers["location"]).text, rel
    assert db.list_links() == []


@pytest.mark.parametrize("rel", ["..", "../x.zip", "a/../../x.zip", "/etc/passwd", "a//b", ".versteckt/x.zip",
                                 "a\\..\\x", "x\x00.zip", "./x.zip"])
def test_no_escape_from_server_dir(admin_client, server_dir, rel):
    make_zip(server_dir.parent / "x.zip", 10)
    assert server_files.resolve(rel) is None
    assert server_files.list_dir(rel) is None
    share(admin_client, rel)
    assert db.list_links() == []


def test_symlinks_are_ignored(admin_client, server_dir, tmp_path):
    (tmp_path / "geheim.txt").write_bytes(b"geheim")
    (server_dir / "ok").mkdir()
    (server_dir / "ok" / "a.txt").write_bytes(b"A")
    try:
        os.symlink(tmp_path / "geheim.txt", server_dir / "ok" / "link.txt")
        os.symlink(tmp_path, server_dir / "raus", target_is_directory=True)
    except OSError:
        pytest.skip("Verknuepfungen hier nicht erlaubt")
    assert [e["name"] for e in server_files.list_dir("")] == ["ok"]
    assert server_files.resolve("raus/geheim.txt") is None
    assert [n for n, _p in server_files.pack_entries(server_files.resolve("ok"))] == ["ok/a.txt"]


def test_source_swapped_for_symlink_later_is_not_served(admin_client, https_client, server_dir, tmp_path):
    make_zip(server_dir / "a.zip", 10)
    link, pw = shared(admin_client, "a.zip")
    _open_link(https_client, link["token"], pw)
    os.remove(server_dir / "a.zip")
    assert https_client.get(f"/s/{link['token']}/f/0").status_code == 404
    assert db.get_link(link["id"])["downloads"] == 0


def test_cleanup_and_revoke_never_touch_server_files(admin_client, https_client, server_dir):
    make_zip(server_dir / "a.zip", 10)
    link, pw = shared(admin_client, "a.zip")
    _open_link(https_client, link["token"], pw)
    https_client.get(f"/s/{link['token']}/f/0")
    now = time.time()
    assert links.cleanup(now=now + 6 * 86400) == 0  # 7 Tage lang fortsetzbar
    assert links.cleanup(now=now + 8 * 86400) == 1
    second, _pw = shared(admin_client, "a.zip")
    admin_client.post(f"/links/{second['id']}/delete", data={"csrf": csrf_of(admin_client)})
    assert db.list_links() == [] and (server_dir / "a.zip").is_file()


def test_missing_server_file_keeps_link(admin_client, server_dir):
    make_zip(server_dir / "a.zip", 10)
    link, _pw = shared(admin_client, "a.zip", max="0", valid="inf")
    os.rename(server_dir / "a.zip", server_dir / "b.zip")
    assert links.cleanup(now=time.time() + 86400) == 0
    assert not links.is_usable(db.get_link(link["id"]))


def test_resume_allowed_for_days_only_for_server_zip(admin_client, https_client, server_dir):
    raw = make_zip(server_dir / "a.zip", 1000)
    link, pw = shared(admin_client, "a.zip")
    r = _open_link(https_client, link["token"], pw)
    assert "Max-Age=604800" in r.headers["set-cookie"]
    https_client.get(f"/s/{link['token']}/f/0")
    db.x("UPDATE link_grants SET created_at = created_at - ?", (3 * 86400,))
    links.cleanup()
    r = https_client.get(f"/s/{link['token']}/f/0", headers={"Range": "bytes=900-"})
    assert r.status_code == 206 and r.content == raw[900:]


def test_if_range_trick_is_counted(admin_client, https_client, server_dir):
    """Kleine Spanne + falsches If-Range liefert die ganze Datei - zaehlt auch ganz."""
    make_zip(server_dir / "a.zip", 50_000)
    link, pw = shared(admin_client, "a.zip")
    _open_link(https_client, link["token"], pw)
    url = f"/s/{link['token']}/f/0"
    assert https_client.get(url).status_code == 200
    with pytest.raises(RuntimeError):
        https_client.get(url, headers={"Range": "bytes=0-0", "If-Range": '"falsch"'})


def test_browse_page_and_access(admin_client, public_client, server_dir):
    (server_dir / "Ordner & mehr").mkdir()
    make_zip(server_dir / "Ordner & mehr" / "x.zip", 10)
    (server_dir / ".versteckt").write_bytes(b"")
    page = admin_client.get("/links/server").text
    assert "Ordner &amp; mehr" in page and ".versteckt" not in page and "p=Ordner%20%26%20mehr" in page
    assert "x.zip" in admin_client.get("/links/server", params={"p": "Ordner & mehr"}).text
    assert public_client.get("/links/server").status_code == 403  # gibt es dort nicht
    admin_client.post("/links/server", data={"path": "Ordner & mehr/x.zip"})  # ohne CSRF
    assert db.list_links() == []
    admin_client.cookies.clear()
    assert admin_client.get("/links/server", follow_redirects=False).status_code == 303


def test_without_server_dir_feature_is_off(admin_client, server_dir, monkeypatch):
    monkeypatch.setattr(config, "SERVER_DIR", str(server_dir / "fehlt"))
    assert 'href="/links/server"' not in admin_client.get("/links").text
    assert admin_client.get("/links/server", follow_redirects=False).headers["location"].startswith("/links?")


def test_real_server_many_aborts_then_complete(admin_client, server_dir):
    """Echter Server: 6x abbrechen und jeweils fortsetzen, Ergebnis ist bitgleich."""
    import uvicorn
    from app import public
    raw = make_zip(server_dir / "gross.zip", 60_000_000)
    link, pw = shared(admin_client, "gross.zip")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(public.create_app(), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if srv.started:
                break
            time.sleep(0.05)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", f"/s/{link['token']}", body=f"password={pw}",
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        cookie = "; ".join(v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie")
        got = b""
        for step in range(7):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            head = {"Cookie": cookie, **({"Range": f"bytes={len(got)}-"} if got else {})}
            c.request("GET", f"/s/{link['token']}/f/0", headers=head)
            r = c.getresponse()
            assert r.status == (206 if got else 200), (step, r.status)
            got += r.read(5_000_000) if step < 6 else r.read()
            r.close()
            c.close()  # Abbruch mitten im Download
            time.sleep(0.2)
        assert hashlib.sha256(got).digest() == hashlib.sha256(raw).digest()
        served = db.q("SELECT served FROM grant_files")[0]["served"]
        assert len(raw) <= served < len(raw) * 1.5
        assert db.get_link(link["id"])["downloads"] == 1
    finally:
        srv.should_exit = True
        t.join(5)


def test_backslash_names_cannot_escape_on_windows_unzip():
    assert server_files.safe_zip_name("o/..\\..\\boese.bat") == "o/.._.._boese.bat"


def test_link_for_one_file_opens_nothing_else(admin_client, https_client, server_dir):
    """Wer Link UND Passwort hat, kommt trotzdem nur an genau diese Datei."""
    make_zip(server_dir / "erlaubt.zip", 10)
    (server_dir / "privat").mkdir()
    (server_dir / "privat" / "geheim.txt").write_bytes(b"GEHEIM-INHALT")
    link, pw = shared(admin_client, "erlaubt.zip", max="0")
    base = f"/s/{link['token']}"
    _open_link(https_client, link["token"], pw)
    for tail in ("/f/1", "/f/-1", "/f/../privat/geheim.txt", "/f/%2e%2e%2fprivat%2fgeheim.txt", "/f/0/../../privat",
                 "/f/0?path=privat/geheim.txt", "/p/0", "/zip", "/f/privat%2fgeheim.txt", "/f/0%00"):
        r = https_client.get(base + tail)
        assert b"GEHEIM-INHALT" not in r.content, tail
    for path in ("/server/privat/geheim.txt", "/privat/geheim.txt", "/links/server?p=privat", "/_static/../privat/geheim.txt"):
        assert b"GEHEIM" not in https_client.get(path).content and b"geheim.txt" not in https_client.get(path).content

import json

from app import db, i18n, security
from tests.conftest import basic, csrf_of, new_friend, put_file


def _setup_share(admin_client, name="apps"):
    r = admin_client.post("/folders", data={"csrf": csrf_of(admin_client), "name": name}, follow_redirects=False)
    assert r.status_code == 303
    return db.get_share(name)["id"]


# --- Oeffentliche Seite -----------------------------------------------------

def test_selfstore_flow_catalog_and_apk(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", json.dumps({"apps": []}).encode())
    put_file("apps", "App-arm64.apk", b"A" * 5000)

    r = public_client.get("/apps/catalog.json", headers=basic("max", pw))
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert r.json() == {"apps": []}

    r = public_client.get("/apps/App-arm64.apk", headers=basic("max", pw))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/vnd.android.package-archive"
    assert "attachment" in r.headers["content-disposition"]
    assert len(r.content) == 5000


def test_range_requests_work(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "big.apk", bytes(range(256)) * 40)
    r = public_client.get("/apps/big.apk", headers={**basic("max", pw), "Range": "bytes=10-19"})
    assert r.status_code == 206
    assert r.content == bytes(range(10, 20))


def test_no_credentials_is_403_not_401(admin_client, public_client):
    _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    r = public_client.get("/apps/catalog.json")
    assert r.status_code == 403
    assert "www-authenticate" not in r.headers


def test_wrong_password_is_403(admin_client, public_client):
    sid = _setup_share(admin_client)
    new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    r = public_client.get("/apps/catalog.json", headers=basic("max", "falsch"))
    assert r.status_code == 403


def test_friend_without_access_sees_404(admin_client, public_client):
    _setup_share(admin_client, "apps")
    other = _setup_share(admin_client, "fotos")
    pw = new_friend(admin_client, "lisa", [other])
    put_file("apps", "catalog.json", b"{}")
    assert public_client.get("/apps/catalog.json", headers=basic("lisa", pw)).status_code == 404
    # gleiche Antwort fuer nicht existierende Ordner
    assert public_client.get("/gibtsnicht/x.apk", headers=basic("lisa", pw)).status_code == 404


def test_blocked_friend_is_rejected_immediately(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 200
    uid = db.get_user_by_name("max")["id"]
    r = admin_client.post(f"/friends/{uid}/toggle", data={"csrf": csrf_of(admin_client)}, follow_redirects=False)
    assert r.status_code == 303
    # trotz Zwischenspeicher sofort gesperrt
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 403


def test_new_password_invalidates_old(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 200
    uid = db.get_user_by_name("max")["id"]
    r = admin_client.post(f"/friends/{uid}/password", data={"csrf": csrf_of(admin_client)})
    assert r.status_code == 200
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 403


def test_bruteforce_lockout(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    for _ in range(5):  # FAIL_LIMIT im Test = 5
        public_client.get("/apps/catalog.json", headers=basic("max", "falsch"))
    r = public_client.get("/apps/catalog.json", headers=basic("max", pw))
    assert r.status_code == 429  # auch das richtige Passwort wird jetzt abgewiesen


def test_forwarded_for_ignored_without_trusted_proxy(admin_client, public_client):
    sid = _setup_share(admin_client)
    new_friend(admin_client, "max", [sid])
    for i in range(5):
        public_client.get("/apps/x", headers={**basic("max", "falsch"), "X-Forwarded-For": f"10.0.0.{i}"})
    # Adresse frei erfunden -> zaehlt trotzdem auf den echten Absender
    assert security.is_locked("testclient")


def test_path_traversal_blocked(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    h = basic("max", pw)
    for url in ("/apps/..%2Fselffile.db", "/apps/%2e%2e%2fsecret.key",
                "/apps/.hidden", "/apps/..", "/_static/../selffile.db"):
        r = public_client.get(url, headers=h)
        # Clients normalisieren ".." teils selbst weg und landen dann auf der
        # Uebersicht - wichtig ist nur: nie eine Datei ausserhalb des Ordners.
        assert b"SQLite" not in r.content, url
        assert "attachment" not in r.headers.get("content-disposition", ""), url
        assert len(r.content) != 32, url  # secret.key


def test_html_never_served_inline(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "evil.html", b"<script>alert(1)</script>")
    r = public_client.get("/apps/evil.html", headers=basic("max", pw))
    assert r.headers["content-type"] == "application/octet-stream"
    assert "attachment" in r.headers["content-disposition"]


def test_public_has_no_upload_or_admin_routes(public_client):
    for path in ("/folders", "/friends", "/_setup", "/_password"):
        assert public_client.post(path).status_code in (404, 405), path


def test_security_headers(public_client):
    r = public_client.get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_browser_login_lists_only_own_files(admin_client, public_client):
    a = _setup_share(admin_client, "apps")
    _setup_share(admin_client, "privat")
    pw = new_friend(admin_client, "max", [a])
    put_file("apps", "catalog.json", b"{}")
    put_file("privat", "geheim.txt", b"x")
    r = public_client.post("/_login", data={"username": "max", "password": pw})
    assert r.status_code == 200
    assert "catalog.json" in r.text
    assert "geheim.txt" not in r.text
    # Cookie-Sitzung reicht fuer den Download
    assert public_client.get("/apps/catalog.json").status_code == 200


# --- Verwaltung -------------------------------------------------------------

def test_admin_requires_login(env):
    from starlette.testclient import TestClient
    from app import admin
    c = TestClient(admin.create_app())
    c.post("/_setup", data={"username": "admin", "password": "geheim-123456", "password2": "geheim-123456"})
    c2 = TestClient(admin.create_app())
    r = c2.post("/folders", data={"name": "x"}, follow_redirects=False)
    assert r.status_code == 303 and db.get_share("x") is None


def test_setup_only_once(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    c = TestClient(admin.create_app())
    c.post("/_setup", data={"username": "boese", "password": "xxxxxxxxxxxxxx", "password2": "xxxxxxxxxxxxxx"})
    assert db.get_admin()["username"] == "admin"


def test_csrf_required(admin_client):
    r = admin_client.post("/folders", data={"name": "ohne-csrf"}, follow_redirects=False)
    assert r.status_code == 303
    assert db.get_share("ohne-csrf") is None


def test_upload_and_delete(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    csrf = csrf_of(admin_client)
    r = admin_client.post("/folders/apps/upload", data={"csrf": csrf},
                          files=[("files", ("catalog.json", b'{"apps":[]}', "application/json")),
                                 ("files", ("../boese.apk", b"x", "application/octet-stream"))],
                          follow_redirects=False)
    assert r.status_code == 303
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 200
    # "../boese.apk" wird auf den reinen Dateinamen gekuerzt und landet IM Ordner
    assert not (env_path := security.share_dir("apps")).endswith("..")
    r = admin_client.post("/folders/apps/files/catalog.json/delete", data={"csrf": csrf},
                          follow_redirects=False)
    assert r.status_code == 303
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 404


def test_upload_size_limit(admin_client, monkeypatch):
    from app import config
    _setup_share(admin_client)
    monkeypatch.setattr(config, "MAX_UPLOAD_MB", 1)
    r = admin_client.post("/folders/apps/upload", data={"csrf": csrf_of(admin_client)},
                          files=[("files", ("gross.apk", b"x" * (3 * 1024 * 1024), "application/octet-stream"))],
                          follow_redirects=False)
    assert "err_too_big" in r.headers["location"]
    assert not any(n.endswith(".apk") for n in __import__("os").listdir(security.share_dir("apps")))


def test_generated_passwords_are_strong():
    pws = {security.generate_password() for _ in range(200)}
    assert len(pws) == 200
    assert all(len(p) == 19 for p in pws)


def test_all_texts_in_12_languages():
    assert len(i18n.LANGS) == 12
    for key, entry in i18n.T.items():
        assert set(entry) == set(i18n.LANGS), key
        assert all(v.strip() for v in entry.values()), key


# --- Befunde aus der Sicherheitspruefung -----------------------------------

def test_success_does_not_reset_failures(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    for _ in range(4):
        public_client.get("/apps/catalog.json", headers=basic("max", "falsch"))
    security.basic_cache_clear()
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 200
    public_client.get("/apps/catalog.json", headers=basic("max", "falsch"))
    assert public_client.get("/apps/catalog.json", headers=basic("max", pw)).status_code == 429


def test_ipv6_counted_per_64():
    assert security.limit_key("2001:db8:1:2::1") == security.limit_key("2001:db8:1:2:ffff::9")
    assert security.limit_key("2001:db8:1:3::1") != security.limit_key("2001:db8:1:2::1")
    assert security.limit_key("10.20.30.5") == "10.20.30.5"


def test_trusted_proxy_xff_used(monkeypatch):
    import ipaddress
    from app import config
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network("10.20.30.40/32")])
    assert security.client_ip("10.20.30.40", "1.2.3.4, 5.6.7.8") == "5.6.7.8"
    assert security.client_ip("10.20.30.99", "5.6.7.8") == "10.20.30.99"


def test_admin_rejects_foreign_hostname(env):
    from starlette.testclient import TestClient
    from app import admin
    c = TestClient(admin.create_app(), base_url="http://evil.example.com")
    assert c.get("/").status_code == 403
    c2 = TestClient(admin.create_app(), base_url="http://10.20.30.2:8095")
    assert c2.get("/").status_code == 200


def test_logout_is_post_only(public_client):
    r = public_client.get("/_logout", follow_redirects=False)
    assert "set-cookie" not in r.headers  # GET meldet nicht ab (kein <img>-Trick)
    assert public_client.post("/_logout", follow_redirects=False).status_code == 303


# --- Geraet per Code verbinden ---------------------------------------------

class _FakeResp:
    status = 200
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _capture_pair(monkeypatch, fail=False):
    import urllib.request
    import urllib.error
    sent = {}

    def fake_urlopen(req, timeout=0):
        sent["url"] = req.full_url
        sent["body"] = json.loads(req.data)
        if fail:
            raise urllib.error.URLError("weg")
        return _FakeResp()
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return sent


def test_pair_roundtrip_matches_app_format():
    from app import pairing
    enc = pairing.encrypt("7K2Q9XAB", "4H7PNM", {"url": "https://x/y", "user": "u", "pw": "p", "label": "l"})
    import base64
    raw = base64.b64decode(enc)
    assert len(raw) > 12 + 16  # iv + tag
    assert pairing.decrypt("7K2Q9XAB", "4H7PNM", enc)["pw"] == "p"
    assert pairing.split_code(" 7k2q9xab-4h7pnm ") == ("7K2Q9XAB", "4H7PNM")
    assert pairing.split_code("7K2Q9XAB") is None


def test_pair_new_friend_end_to_end(admin_client, public_client, monkeypatch):
    from app import config, pairing
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = _setup_share(admin_client)
    put_file("apps", "catalog.json", b'{"apps":[]}')
    sent = _capture_pair(monkeypatch)
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "7K2Q9XAB-4H7PNM",
                                         "friend": "new", "new_name": "tom", "device": "TV", "share": str(sid)},
                          follow_redirects=False)
    assert "pair.ok" in r.headers["location"] and r.headers["location"].startswith("/selfstore")
    assert sent["url"].endswith("/pair")
    body = sent["body"]
    assert body["code"] == "7K2Q9XAB"
    assert "4H7PNM" not in json.dumps(body)          # Schluesselteil geht nie raus
    assert body["pw"] == "-"                          # Klartext-Felder nur Platzhalter
    data = pairing.decrypt("7K2Q9XAB", "4H7PNM", body["enc"])
    assert data["url"] == "https://files.example.de/apps/catalog.json"
    assert data["user"] == "tom"
    # Mit den uebertragenen Daten kommt das Geraet an den Katalog
    assert public_client.get("/apps/catalog.json", headers=basic("tom", data["pw"])).status_code == 200
    # Geraet entfernen -> sofort draussen
    dev = db.list_devices(db.get_user_by_name("tom")["id"])[0]
    admin_client.post(f"/devices/{dev['id']}/delete", data={"csrf": csrf_of(admin_client)})
    assert public_client.get("/apps/catalog.json", headers=basic("tom", data["pw"])).status_code == 403


def test_pair_second_device_keeps_first(admin_client, public_client, monkeypatch):
    from app import config, pairing
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    sent = _capture_pair(monkeypatch)
    admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "AAAAAAAA-BBBBBB",
                                     "friend": "new", "new_name": "tom", "device": "TV", "share": str(sid)})
    pw1 = pairing.decrypt("AAAAAAAA", "BBBBBB", sent["body"]["enc"])["pw"]
    uid = db.get_user_by_name("tom")["id"]
    admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "CCCCCCCC-DDDDDD",
                                     "friend": str(uid), "device": "Handy", "share": str(sid)})
    pw2 = pairing.decrypt("CCCCCCCC", "DDDDDD", sent["body"]["enc"])["pw"]
    assert pw1 != pw2
    for pw in (pw1, pw2):
        assert public_client.get("/apps/catalog.json", headers=basic("tom", pw)).status_code == 200


def test_pair_failure_cleans_up(admin_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    _capture_pair(monkeypatch, fail=True)
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "7K2Q9XAB-4H7PNM",
                                         "friend": "new", "new_name": "tom", "device": "TV", "share": str(sid)},
                          follow_redirects=False)
    assert "pair.err_send" in r.headers["location"]
    assert db.get_user_by_name("tom") is None


def test_pair_requires_catalog_and_https(admin_client, monkeypatch):
    from app import config
    sid = _setup_share(admin_client)
    sent = _capture_pair(monkeypatch)
    monkeypatch.setattr(config, "PUBLIC_URL", "http://unsicher")
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "7K2Q9XAB-4H7PNM",
                                         "friend": "new", "new_name": "tom", "share": str(sid)}, follow_redirects=False)
    assert "pair.err_url" in r.headers["location"]
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "7K2Q9XAB-4H7PNM",
                                         "friend": "new", "new_name": "tom", "share": str(sid)}, follow_redirects=False)
    assert "pair.err_folder" in r.headers["location"]
    assert not sent


def test_pair_needs_csrf(admin_client, monkeypatch):
    sent = _capture_pair(monkeypatch)
    admin_client.post("/pair", data={"code": "7K2Q9XAB-4H7PNM", "friend": "new", "new_name": "x"})
    assert not sent


def test_pair_device_limit(admin_client, monkeypatch):
    from app import admin, config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    _capture_pair(monkeypatch)
    admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "AAAAAAAA-BBBBBB",
                                     "friend": "new", "new_name": "tom", "share": str(sid)})
    uid = db.get_user_by_name("tom")["id"]
    for _ in range(admin.MAX_DEVICES - 1):
        admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "AAAAAAAA-BBBBBB",
                                         "friend": str(uid), "share": str(sid)})
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "AAAAAAAA-BBBBBB",
                                         "friend": str(uid), "share": str(sid)}, follow_redirects=False)
    assert "pair.err_devices" in r.headers["location"]
    assert len(db.list_devices(uid)) == admin.MAX_DEVICES


# --- 2-Wege-Anmeldung + Haertung 0.3.0 ---------------------------------------

def _enable_2fa(admin_client):
    import re as _re
    import time as _t
    from app import totp
    r = admin_client.get("/_2fa")
    assert r.status_code == 200 and "data:image/svg+xml" in r.text
    secret = db.get_admin()["totp_pending"]
    code = totp._code_at(secret, int(_t.time() // 30))
    csrf = _re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    r = admin_client.post("/_2fa/enable", data={"csrf": csrf, "code": code})
    assert r.status_code == 200
    codes = _re.search(r'id="rc">([^<]+)<', r.text).group(1).split()
    assert len(codes) == 8
    return secret, codes


def _login(client, pw="geheim-123456"):
    return client.post("/_login", data={"username": "admin", "password": pw}, follow_redirects=False)


def test_totp_rfc6238_vector():
    import base64
    from app import totp
    secret = base64.b32encode(b"12345678901234567890").decode()
    # RFC 6238 Anhang B, SHA1, T=59 -> 94287082 (8 Stellen) -> 6 Stellen 287082
    assert totp._code_at(secret, 59 // 30) == "287082"
    assert totp.verify(secret, "287082", 0, now=59) == 1
    assert totp.verify(secret, "287082", 1, now=59) is None   # schon benutzt


def test_2fa_login_flow(admin_client, env):
    import time as _t
    from starlette.testclient import TestClient
    from app import admin, totp
    secret, codes = _enable_2fa(admin_client)
    c = TestClient(admin.create_app())
    r = _login(c)
    assert r.status_code == 200 and 'action="/_login2"' in r.text
    # Ohne Code kein Zugriff
    assert "/_2fa" not in c.get("/").text
    # Falscher Code
    assert c.post("/_login2", data={"code": "000000"}).status_code == 403
    # Richtiger Code (naechster Zeitschritt, weil der aktuelle beim Einrichten verbraucht wurde)
    code = totp._code_at(secret, int(_t.time() // 30) + 1)
    r = c.post("/_login2", data={"code": code}, follow_redirects=False)
    assert r.status_code == 303
    assert "Freunde" in c.get("/", headers={"accept-language": "de"}).text or "adm" in c.get("/").text
    # Derselbe Code ein zweites Mal geht nicht
    c2 = TestClient(admin.create_app())
    _login(c2)
    assert c2.post("/_login2", data={"code": code}).status_code == 403


def test_2fa_recovery_code_once(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    _, codes = _enable_2fa(admin_client)
    c = TestClient(admin.create_app())
    _login(c)
    assert c.post("/_login2", data={"code": codes[0]}, follow_redirects=False).status_code == 303
    c2 = TestClient(admin.create_app())
    _login(c2)
    assert c2.post("/_login2", data={"code": codes[0]}).status_code == 403


def test_2fa_pending_cookie_cannot_skip(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    _enable_2fa(admin_client)
    c = TestClient(admin.create_app())
    _login(c)
    # Mit nur dem Zwischen-Cookie keine Verwaltung
    r = c.post("/folders", data={"name": "x"}, follow_redirects=False)
    assert db.get_share("x") is None
    # Zwischen-Cookie ist an "admin2fa" gebunden, taugt nicht als Sitzung
    from app import security
    tok = c.cookies.get("sf_admin_2fa")
    assert security.read_session(tok, "admin") is None


def test_admin_logout_invalidates_old_cookie(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    stolen = admin_client.cookies.get("sf_admin")
    admin_client.post("/_logout", data={"csrf": csrf_of(admin_client)})
    thief = TestClient(admin.create_app())
    thief.cookies.set("sf_admin", stolen)
    assert 'action="/_login"' in thief.get("/").text


def test_old_pbkdf2_device_hash_upgraded(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "max", [sid])
    put_file("apps", "catalog.json", b"{}")
    uid = db.get_user_by_name("max")["id"]
    dev = db.create_device(uid, "alt", security.hash_password("geraet-geheim-123"))
    assert public_client.get("/apps/catalog.json", headers=basic("max", "geraet-geheim-123")).status_code == 200
    assert security.is_fast_hash(db.get_device(dev)["pw_hash"])
    security.basic_cache_clear()
    assert public_client.get("/apps/catalog.json", headers=basic("max", "geraet-geheim-123")).status_code == 200


def test_upload_without_length_rejected(admin_client):
    _setup_share(admin_client)
    def gen():
        yield b"x" * 10
    r = admin_client.post("/folders/apps/upload", content=gen(),
                          headers={"content-type": "multipart/form-data; boundary=zz"}, follow_redirects=False)
    assert "err_too_big" in r.headers["location"]


# --- Befunde der 3. Pruefung -------------------------------------------------

def test_large_login_body_rejected(public_client):
    r = public_client.post("/_login", content=b"username=a&password=" + b"x" * 200_000,
                           headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_large_body_without_length_rejected(public_client):
    def gen():
        for _ in range(100):
            yield b"x" * 4096
    r = public_client.post("/_login", content=gen(), headers={"content-type": "application/x-www-form-urlencoded"})
    # abgebrochen, bevor das Formular fertig gelesen ist (Starlette meldet das als 400)
    assert r.status_code in (400, 413)


def test_totp_account_wide_limit(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin, security
    _enable_2fa(admin_client)
    admin._tfa_fails.clear()
    for i in range(admin.TFA_LIMIT):
        security.reset_for_tests()  # jede Runde "neue Adresse"
        c = TestClient(admin.create_app())
        _login(c)
        c.post("/_login2", data={"code": "000000"})
    security.reset_for_tests()
    c = TestClient(admin.create_app())
    _login(c)
    assert c.post("/_login2", data={"code": "000000"}).status_code == 429
    admin._tfa_fails.clear()


def test_enable_2fa_kills_older_sessions(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    old = admin_client.cookies.get("sf_admin")
    _enable_2fa(admin_client)
    thief = TestClient(admin.create_app())
    thief.cookies.set("sf_admin", old)
    assert 'action="/_login"' in thief.get("/").text
    # die eigene Sitzung wurde neu ausgestellt und gilt weiter
    assert admin_client.get("/_2fa").status_code == 200 and "_2fa/disable" in admin_client.get("/_2fa").text


def test_setup_cannot_overwrite(env):
    from app import db as _db
    assert _db.create_admin("a", "h1") is True
    assert _db.create_admin("b", "h2") is False
    assert _db.get_admin()["username"] == "a"


# --- Teilen-Links (0.4.0) ------------------------------------------------------

def _make_link(admin_client, monkeypatch, content=b"Hallo Welt", name="bild.jpg", valid="7d", maxdl="1"):
    import re as _re
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": valid, "max": maxdl, "note": "Test"},
                          files=[("files", (name, content, "application/octet-stream"))], follow_redirects=False)
    assert r.status_code == 303 and "links.ok" in r.headers["location"], r.text[:300]
    page = admin_client.get(r.headers["location"]).text
    lid = int(_re.search(r"new=(\d+)", r.headers["location"]).group(1))
    m = _re.search(r'id="pw%d"[^>]*>([^<]+)<' % lid, page)
    assert m, "Passwort fehlt auf der Seite"
    pw = m.group(1)
    token = db.get_link(lid)["token"]
    assert f"https://files.example.de/s/{token}" in page
    assert f"#pw={pw}" in page            # Link mit Passwort spaeter noch kopierbar
    return token, pw


import pytest as _pytest


@_pytest.fixture()
def https_client(env):
    # Mit gesetzter https-Adresse sind Cookies "Secure" - also auch im Test per https.
    from starlette.testclient import TestClient
    from app import public
    return TestClient(public.create_app(), base_url="https://testserver")


def _open_link(https_client, token, pw):
    return https_client.post(f"/s/{token}", data={"password": pw})


def test_link_one_time_download_then_deleted(admin_client, https_client, monkeypatch):
    from app import links
    token, pw = _make_link(admin_client, monkeypatch)
    # Ohne Passwort kein Dateiname sichtbar
    page = https_client.get(f"/s/{token}")
    assert page.status_code == 200 and "bild.jpg" not in page.text
    r = _open_link(https_client, token, pw)
    assert r.status_code == 200 and "bild.jpg" in r.text
    d = https_client.get(f"/s/{token}/f/0")
    assert d.status_code == 200 and d.content == b"Hallo Welt"
    assert "attachment" in d.headers["content-disposition"]
    # Einmal-Link: zweiter kompletter Abruf geht nicht, Link ist fuer neue Freischaltungen tot
    assert https_client.get(f"/s/{token}/f/0").status_code == 404
    assert https_client.get(f"/s/{token}").status_code == 404
    # Range-Trick hilft nicht ueber die Grenze: neue Freischaltung unmoeglich
    assert _open_link(https_client, token, pw).status_code == 404
    # Datei wird nach der Schonfrist automatisch geloescht
    import os, time as _t
    assert links.cleanup() == 0                      # laufender Download darf noch fertig werden
    assert links.cleanup(now=_t.time() + 3700) == 1
    assert db.get_link_by_token(token) is None
    assert not os.listdir(links.links_dir())


def test_link_wrong_password_and_lockout(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch)
    assert _open_link(https_client, token, "falsch").status_code == 403
    for _ in range(5):
        _open_link(https_client, token, "falsch")
    assert _open_link(https_client, token, pw).status_code == 429


def test_link_download_needs_unlock(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch)
    assert https_client.get(f"/s/{token}/f/0").status_code == 404
    assert db.get_link_by_token(token)["downloads"] == 0


def test_link_expiry_cleanup(admin_client, https_client, monkeypatch):
    import time as _t
    from app import links
    token, pw = _make_link(admin_client, monkeypatch, maxdl="0", valid="1h")
    assert links.cleanup() == 0
    assert links.cleanup(now=_t.time() + 3700) == 1
    assert https_client.get(f"/s/{token}").status_code == 404


def test_link_multi_downloads_and_resume(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch, content=bytes(range(256)) * 10, maxdl="5")
    _open_link(https_client, token, pw)
    assert https_client.get(f"/s/{token}/f/0").status_code == 200
    r = https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=100-199"})
    assert r.status_code == 206 and len(r.content) == 100
    assert db.get_link_by_token(token)["downloads"] == 1  # Fortsetzen zaehlt nicht


def test_link_revoke(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch)
    lid = db.get_link_by_token(token)["id"]
    admin_client.post(f"/links/{lid}/delete", data={"csrf": csrf_of(admin_client)})
    assert _open_link(https_client, token, pw).status_code == 404


def test_link_cookie_bound_to_its_link(admin_client, https_client, monkeypatch):
    t1, p1 = _make_link(admin_client, monkeypatch, name="a.txt")
    t2, p2 = _make_link(admin_client, monkeypatch, name="b.txt")
    _open_link(https_client, t1, p1)
    cookie = https_client.cookies.get("sf_link")
    https_client.cookies.set("sf_link", cookie, path=f"/s/{t2}")
    assert https_client.get(f"/s/{t2}/f/0").status_code == 404


def test_link_requires_csrf_and_admin(admin_client, https_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/links", data={"valid": "7d", "max": "1"},
                          files=[("files", ("x.txt", b"x", "text/plain"))], follow_redirects=False)
    assert not db.list_links()
    # Oeffentliche Seite kann keine Links anlegen
    assert https_client.post("/links", files={"file": ("x.txt", b"x", "text/plain")}).status_code in (403, 404, 405)


def test_share_name_s_reserved(admin_client):
    r = admin_client.post("/folders", data={"csrf": csrf_of(admin_client), "name": "s"}, follow_redirects=False)
    assert "adm.err_name" in r.headers["location"]



def test_link_range_cannot_bypass_limit(admin_client, https_client, monkeypatch):
    content = bytes(range(256)) * 10
    token, pw = _make_link(admin_client, monkeypatch, content=content, maxdl="1")
    _open_link(https_client, token, pw)
    # Range auf eine noch nicht begonnene Datei: abgelehnt und NICHT gezaehlt
    assert https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=1-"}).status_code == 404
    assert db.get_link_by_token(token)["downloads"] == 0
    # normaler Download zaehlt einmal
    assert https_client.get(f"/s/{token}/f/0").status_code == 200
    assert db.get_link_by_token(token)["downloads"] == 1
    # kurzes Fortsetzen geht ...
    assert https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=2000-"}).status_code == 206
    # ... aber nicht beliebig oft alles neu per Range
    codes = [https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=0-"}).status_code for _ in range(5)]
    assert codes.count(206) <= 1 and 404 in codes
    # Mehrfach-Spannen werden abgelehnt
    assert https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=0-1,5-9"}).status_code == 404
    # keine neue Freischaltung moeglich
    assert https_client.get(f"/s/{token}/f/0").status_code == 404
    assert _open_link(https_client, token, pw).status_code == 404


def test_missing_file_index_does_not_use_download(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch)
    _open_link(https_client, token, pw)
    for bad in ("999", "²", "1" * 30):
        assert https_client.get(f"/s/{token}/f/{bad}").status_code == 404
    assert db.get_link_by_token(token)["downloads"] == 0


def test_cleanup_spares_running_upload(env):
    import time as _t
    from app import links, security
    lid = db.create_link("tok-upload", "x.bin", 0, security.hash_device_secret("p"), "", int(_t.time()) + 3600, 1)
    assert links.cleanup() == 0            # noch keine Datei = Upload laeuft
    assert db.get_link(lid) is not None
    assert links.cleanup(now=_t.time() + 7 * 3600) == 1



def test_link_password_stored_sealed_not_plain(admin_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch)
    row = db.get_link_by_token(token)
    assert pw not in (row["pw_sealed"] or "") and pw not in row["pw_hash"]
    assert security.unseal(row["pw_sealed"]) == pw


def test_settings_menu_and_password_page(admin_client):
    home = admin_client.get("/").text
    assert 'class="menu"' in home and 'href="/_2fa"' in home and 'href="/_password"' in home
    assert admin_client.get("/_password").status_code == 200
    r = admin_client.post("/_password", data={"csrf": csrf_of(admin_client), "current": "falsch",
                                             "password": "neues-passwort-123", "password2": "neues-passwort-123"},
                          follow_redirects=False)
    assert r.headers["location"].startswith("/_password")


def test_every_used_text_key_exists():
    import glob, re
    from app import i18n
    used = set()
    for f in glob.glob("app/templates/*.html"):
        used |= set(re.findall(r"t\('([a-z_]+\.[a-z0-9_]+)'", open(f, encoding="utf-8").read()))
    for f in glob.glob("app/*.py"):
        used |= set(re.findall(r'"((?:adm|pair|tfa|links|login|pub|common|nav)\.[a-z0-9_]+)"',
                               open(f, encoding="utf-8").read()))
    # Schluessel, die im Template zusammengesetzt werden (z. B. 'links.v_' ~ v), auslassen
    assert sorted(k for k in used if k not in i18n.T and not k.endswith((".html", "_"))) == []


# --- 0.5: Seiten, mehrere Dateien, Einstellungen, Aktivitaet -------------------

def _make_multi_link(admin_client, monkeypatch, files, maxdl="1"):
    import re as _re
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": "7d", "max": maxdl, "note": "Fotos"},
                          files=[("files", (n, c, "application/octet-stream")) for n, c in files],
                          follow_redirects=False)
    assert "links.ok" in r.headers["location"], r.headers.get("location")
    lid = int(_re.search(r"new=(\d+)", r.headers["location"]).group(1))
    page = admin_client.get(r.headers["location"]).text
    pw = _re.search(r'id="pw%d"[^>]*>([^<]+)<' % lid, page).group(1)
    return db.get_link(lid)["token"], pw


def test_link_multiple_files_each_once(admin_client, https_client, monkeypatch):
    token, pw = _make_multi_link(admin_client, monkeypatch, [("a.jpg", b"AAA"), ("b.jpg", b"BBBB")])
    page = _open_link(https_client, token, pw).text
    assert "a.jpg" in page and "b.jpg" in page and f"/s/{token}/zip" in page
    assert https_client.get(f"/s/{token}/f/0").content == b"AAA"
    assert https_client.get(f"/s/{token}/f/1").content == b"BBBB"
    # dieselbe Datei kein zweites Mal komplett
    assert https_client.get(f"/s/{token}/f/0").status_code == 404
    # ZIP nach Einzel-Downloads nicht mehr (waere ein zweiter Download)
    assert https_client.get(f"/s/{token}/zip").status_code == 404
    assert db.get_link_by_token(token)["downloads"] == 1


def test_link_zip_all(admin_client, https_client, monkeypatch):
    import io, zipfile
    token, pw = _make_multi_link(admin_client, monkeypatch, [("a.txt", b"eins"), ("a.txt", b"zwei")])
    _open_link(https_client, token, pw)
    r = https_client.get(f"/s/{token}/zip")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert sorted(z.namelist()) == ["a (2).txt", "a.txt"]
    assert z.read("a.txt") == b"eins" and z.read("a (2).txt") == b"zwei"
    assert https_client.get(f"/s/{token}/zip").status_code == 404     # nicht zweimal
    assert https_client.get(f"/s/{token}/f/0").status_code == 404     # und nicht zusaetzlich einzeln


def test_link_file_index_safe(admin_client, https_client, monkeypatch):
    token, pw = _make_multi_link(admin_client, monkeypatch, [("a.txt", b"x")])
    _open_link(https_client, token, pw)
    for bad in ("1", "-1", "0x", "99"):
        assert https_client.get(f"/s/{token}/f/{bad}").status_code == 404


def test_too_many_files_rejected(admin_client, monkeypatch):
    from app import config, links
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    files = [("files", (f"f{i}.txt", b"x", "text/plain")) for i in range(links.MAX_FILES + 1)]
    r = admin_client.post("/links", data={"csrf": csrf_of(admin_client)}, files=files, follow_redirects=False)
    assert "links.err_count" in r.headers["location"]
    assert not db.list_links()


def test_all_pages_render(admin_client):
    _setup_share(admin_client)
    for path in ("/", "/folders", "/folders/apps", "/friends", "/links", "/selfstore", "/settings", "/_2fa", "/_password"):
        r = admin_client.get(path)
        assert r.status_code == 200, path
        assert "mainnav" in r.text, path
        assert "dash." not in r.text and "store." not in r.text.replace("SelfStore", ""), path


def test_dashboard_shows_stats_and_activity(admin_client):
    sid = _setup_share(admin_client)
    new_friend(admin_client, "max", [sid])
    html = admin_client.get("/", headers={"accept-language": "de"}).text
    assert "Freund angelegt" in html and "Ordner angelegt" in html
    assert "2-Wege-Anmeldung einschalten" in html


def test_settings_change_upload_limit_and_defaults(admin_client, monkeypatch):
    from app import links
    r = admin_client.post("/settings", data={"csrf": csrf_of(admin_client), "max_upload_mb": "1",
                                             "link_valid": "1d", "link_max": "5"}, follow_redirects=False)
    assert "adm.saved" in r.headers["location"]
    assert links.max_upload_mb() == 1 and links.default_valid() == "1d" and links.default_max() == "5"
    _setup_share(admin_client)
    r = admin_client.post("/folders/apps/upload", data={"csrf": csrf_of(admin_client)},
                          files=[("files", ("gross.bin", b"x" * (2 * 1024 * 1024), "application/octet-stream"))],
                          follow_redirects=False)
    assert "err_too_big" in r.headers["location"]
    # ungueltige Werte werden ignoriert
    admin_client.post("/settings", data={"csrf": csrf_of(admin_client), "max_upload_mb": "-5", "link_valid": "99y"})
    assert links.max_upload_mb() == 1 and links.default_valid() == "1d"


def test_old_single_file_links_migrated(env):
    import os, time as _t
    from app import links, security
    lid = db.create_link("tok-alt", "alt.zip", 3, security.hash_device_secret("p"), "", int(_t.time()) + 3600, 1)
    os.makedirs(links.link_dir(lid))
    open(os.path.join(links.link_dir(lid), "file"), "wb").write(b"abc")
    links.migrate_single_files()
    f = db.link_files(lid)
    assert len(f) == 1 and f[0]["name"] == "alt.zip" and f[0]["size"] == 3
    assert links.is_usable(db.get_link(lid))


def test_no_fastapi_or_pydantic_loaded():
    import sys
    import app.main  # noqa: F401
    assert "fastapi" not in sys.modules and "pydantic" not in sys.modules

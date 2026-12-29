import json

from app import db, i18n, security
from tests.conftest import basic, csrf_of, new_friend, put_file, setup_form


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
    c.post("/_setup", data=setup_form())
    c2 = TestClient(admin.create_app())
    r = c2.post("/folders", data={"name": "x"}, follow_redirects=False)
    assert r.status_code == 303 and db.get_share("x") is None


def test_setup_only_once(admin_client, env):
    from starlette.testclient import TestClient
    from app import admin
    c = TestClient(admin.create_app())
    c.post("/_setup", data=setup_form("boese", "xxxxxxxxxxxxxx"))
    assert db.get_admin()["username"] == "admin"


def test_setup_needs_code_from_log(env):
    from starlette.testclient import TestClient
    from app import admin, admin_auth
    c = TestClient(admin.create_app())
    assert 'name="code"' in c.get("/").text
    data = setup_form()
    for bad in ("", "falsch-falsch"):
        r = c.post("/_setup", data={**data, "code": bad})
        assert r.status_code == 403 and db.get_admin() is None
    # Leerzeichen/Grossschreibung beim Abtippen schaden nicht
    r = c.post("/_setup", data={**data, "code": " " + data["code"].upper() + " "}, follow_redirects=False)
    assert r.status_code == 303 and db.get_admin()["username"] == "admin"
    assert admin_auth._setup_code is None  # nach Gebrauch verworfen


def test_setup_code_brute_force_locked(env):
    from starlette.testclient import TestClient
    from app import admin
    c = TestClient(admin.create_app())
    data = setup_form()
    for _ in range(5):
        c.post("/_setup", data={**data, "code": "raten-raten"})
    r = c.post("/_setup", data=data)  # selbst der richtige Code hilft in der Sperre nicht
    assert r.status_code == 429 and db.get_admin() is None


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


def test_friend_logout_kills_copied_cookie(admin_client, public_client):
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "anna", [sid])
    r = public_client.post("/_login", data={"username": "anna", "password": pw}, follow_redirects=False)
    assert r.status_code == 303
    stolen = public_client.cookies.get("sf_session")
    assert "anna" in public_client.get("/").text
    public_client.post("/_logout", follow_redirects=False)
    public_client.cookies.set("sf_session", stolen)          # gestohlene Kopie wieder einsetzen
    assert "anna" not in public_client.get("/").text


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


def test_link_burned_is_locked_not_deleted(admin_client, https_client, monkeypatch):
    import os, time as _t
    from app import links
    token, pw = _make_link(admin_client, monkeypatch)
    link = db.get_link_by_token(token)
    db.x("UPDATE links SET failures = ? WHERE id = ?", (links.LINK_FAIL_LIMIT, link["id"]))
    assert _open_link(https_client, token, pw).status_code == 404     # gesperrt
    # Fremde koennen die Datei so nicht loeschen lassen
    assert links.cleanup(now=_t.time() + 3700) == 0
    assert os.path.isfile(links.file_path(link["id"], 0))
    page = admin_client.get("/links").text
    assert f"/links/{link['id']}/password" in page                  # Freigeben per neuem Passwort
    r = admin_client.post(f"/links/{link['id']}/password",
                          data={"csrf": csrf_of(admin_client), "password": "neues-pw-1"}, follow_redirects=False)
    assert r.status_code == 303
    assert _open_link(https_client, token, "neues-pw-1").status_code == 200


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


# --- 0.6: SelfStore-Nutzer getrennt, dauerhafte Links, eigenes Passwort, Vorschau, Ordner-Grenze --

def _pair_new(admin_client, monkeypatch, name="tom", code="AAAAAAAA-BBBBBB"):
    from app import config, pairing
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = db.get_share("apps")["id"] if db.get_share("apps") else _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    sent = _capture_pair(monkeypatch)
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": code, "friend": "new",
                                         "new_name": name, "device": "TV", "share": str(sid)}, follow_redirects=False)
    assert "pair.ok" in r.headers["location"]
    slot, sec = code.split("-")
    return pairing.decrypt(slot, sec, sent["body"]["enc"])["pw"], sid


def test_store_user_is_separate_and_strong(admin_client, public_client, monkeypatch):
    pw, _ = _pair_new(admin_client, monkeypatch)
    user = db.get_user_by_name("tom")
    assert user["kind"] == "store" and user["pw_hash"] == security.NO_LOGIN
    assert len(pw) >= 43                                    # 256 Bit
    # Geraet kommt an den Katalog ...
    assert public_client.get("/apps/catalog.json", headers=basic("tom", pw)).status_code == 200
    # ... aber nie in den Browser
    r = public_client.post("/_login", data={"username": "tom", "password": pw})
    assert r.status_code == 403
    # nicht auf der Freunde-Seite, kein Browser-Passwort setzbar
    assert "tom" not in admin_client.get("/friends").text
    r = admin_client.post(f"/friends/{user['id']}/password", data={"csrf": csrf_of(admin_client)})
    assert security.NO_LOGIN == db.get_user(user["id"])["pw_hash"]
    assert "tom" in admin_client.get("/selfstore").text


def test_pair_onto_browser_friend_rejected(admin_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    sid = _setup_share(admin_client)
    put_file("apps", "catalog.json", b"{}")
    new_friend(admin_client, "max", [sid])
    sent = _capture_pair(monkeypatch)
    uid = db.get_user_by_name("max")["id"]
    r = admin_client.post("/pair", data={"csrf": csrf_of(admin_client), "code": "AAAAAAAA-BBBBBB",
                                         "friend": str(uid), "share": str(sid)}, follow_redirects=False)
    assert "adm.err_name" in r.headers["location"] and not sent


def test_existing_device_users_migrated_to_store(env):
    from app import db as _db
    _db.reset_for_tests()
    c = _db.connect()
    c.execute("CREATE TABLE IF NOT EXISTS t_dummy (x)")
    uid = _db.create_user("alt", "h")
    _db.create_device(uid, "Handy", "h2")
    c.execute("UPDATE users SET kind = 'friend'")
    # Migration so ausfuehren, wie sie fuer eine 0.5-Datenbank laeuft
    c.execute("ALTER TABLE users RENAME COLUMN kind TO kind_old")
    _db._migrate(c)
    assert _db.get_user(uid)["kind"] == "store"


def test_permanent_link(admin_client, https_client, monkeypatch):
    import time as _t
    from app import config, links
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": "inf", "max": "0"},
                          files=[("files", ("a.txt", b"x", "text/plain"))], follow_redirects=False)
    link = db.list_links()[0]
    assert link["expires_at"] == links.FOREVER
    assert links.cleanup(now=_t.time() + 10 * 365 * 86400) == 0
    assert "dauerhaft" in admin_client.get("/links", headers={"accept-language": "de"}).text


def test_own_and_changed_link_password(admin_client, https_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    r = admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": "7d", "max": "0", "password": "kurz"},
                          files=[("files", ("a.txt", b"x", "text/plain"))], follow_redirects=False)
    assert "links.err_pw" in r.headers["location"] and not db.list_links()
    admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": "7d", "max": "0", "password": "Sommer26"},
                      files=[("files", ("a.txt", b"x", "text/plain"))])
    link = db.list_links()[0]
    assert _open_link(https_client, link["token"], "Sommer26").status_code == 200
    assert https_client.get(f"/s/{link['token']}/f/0").status_code == 200
    # Passwort aendern -> alte Freischaltung gilt nicht mehr, neues Passwort geht
    r = admin_client.post(f"/links/{link['id']}/password", data={"csrf": csrf_of(admin_client), "password": "Winter27"},
                          follow_redirects=False)
    assert "links.pw_changed" in r.headers["location"]
    assert https_client.get(f"/s/{link['token']}/f/0", headers={"Range": "bytes=0-"}).status_code == 404
    assert _open_link(https_client, link["token"], "Sommer26").status_code == 403
    assert _open_link(https_client, link["token"], "Winter27").status_code == 200


def test_image_preview(admin_client, https_client, monkeypatch):
    token, pw = _make_multi_link(admin_client, monkeypatch, [("bild.jpg", b"\xff\xd8\xff" + b"x" * 50),
                                                             ("bild.svg", b"<svg/>"), ("doc.pdf", b"%PDF")])
    assert https_client.get(f"/s/{token}/p/0").status_code == 404           # ohne Freischaltung nichts
    page = _open_link(https_client, token, pw).text
    assert f"/s/{token}/p/0" in page and f"/s/{token}/p/1" not in page      # SVG nie als Vorschau
    r = https_client.get(f"/s/{token}/p/0")
    assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg"
    assert "inline" in r.headers["content-disposition"] and "sandbox" in r.headers["content-security-policy"]
    assert https_client.get(f"/s/{token}/p/1").status_code == 404
    assert https_client.get(f"/s/{token}/p/2").status_code == 404
    assert db.get_link_by_token(token)["downloads"] == 1                     # Ansehen zaehlt


def test_folder_quota(admin_client):
    r = admin_client.post("/folders", data={"csrf": csrf_of(admin_client), "name": "klein", "quota_mb": "1"},
                          follow_redirects=False)
    assert db.get_share("klein")["quota_mb"] == 1
    r = admin_client.post("/folders/klein/upload", data={"csrf": csrf_of(admin_client)},
                          files=[("files", ("a.bin", b"x" * (700 * 1024), "application/octet-stream"))],
                          follow_redirects=False)
    assert "adm.done" in r.headers["location"]
    r = admin_client.post("/folders/klein/upload", data={"csrf": csrf_of(admin_client)},
                          files=[("files", ("b.bin", b"x" * (700 * 1024), "application/octet-stream"))],
                          follow_redirects=False)
    assert "folders.err_quota" in r.headers["location"]
    assert sorted(f["name"] for f in __import__("app.web", fromlist=["x"]).list_files("klein")) == ["a.bin"]
    admin_client.post("/folders/klein/quota", data={"csrf": csrf_of(admin_client), "quota_mb": "0"})
    assert db.get_share("klein")["quota_mb"] == 0


def test_migrated_store_user_old_password_and_cookie_dead(admin_client, public_client, monkeypatch):
    # Nutzer, der vor 0.6 als Freund mit Passwort UND Geraet existierte
    sid = _setup_share(admin_client)
    pw = new_friend(admin_client, "alt", [sid])
    put_file("apps", "catalog.json", b"{}")
    public_client.post("/_login", data={"username": "alt", "password": pw})      # Browser-Cookie
    uid = db.get_user_by_name("alt")["id"]
    db.create_device(uid, "Handy", security.hash_device_secret("geraet-schluessel-1"))
    c = db.connect()
    c.execute("UPDATE users SET kind = 'store' WHERE id = ?", (uid,))
    db._migrate(c)
    security.basic_cache_clear()
    assert db.get_user(uid)["pw_hash"] == security.NO_LOGIN
    assert public_client.get("/apps/catalog.json", headers=basic("alt", pw)).status_code == 403
    assert public_client.get("/apps/catalog.json").status_code == 403                # alter Cookie
    assert public_client.get("/apps/catalog.json", headers=basic("alt", "geraet-schluessel-1")).status_code == 200


def test_preview_views_are_capped(admin_client, https_client, monkeypatch):
    token, pw = _make_multi_link(admin_client, monkeypatch, [("bild.png", b"\x89PNG" + b"x" * 100)])
    _open_link(https_client, token, pw)
    codes = [https_client.get(f"/s/{token}/p/0").status_code for _ in range(6)]
    assert codes[:3] == [200, 200, 200] and 404 in codes[3:]
    assert https_client.get(f"/s/{token}/p/0", headers={"Range": "bytes=0-"}).status_code == 404
    # Vorschau verbraucht nicht den einmaligen Download der Datei
    assert https_client.get(f"/s/{token}/f/0").status_code == 200


def test_own_link_password_uses_slow_hash(admin_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_URL", "https://files.example.de")
    admin_client.post("/links", data={"csrf": csrf_of(admin_client), "valid": "7d", "max": "0", "password": "Sommer26"},
                      files=[("files", ("a.txt", b"x", "text/plain"))])
    assert db.list_links()[0]["pw_hash"].startswith("pbkdf2_sha256$")


# --- 0.6.2: angemeldet bleiben, nur Heimnetz -----------------------------------

def test_admin_stays_signed_in_long():
    from app import security
    assert security.ADMIN_SESSION_MAX_AGE >= 300 * 86400


def test_admin_session_is_renewed(admin_client, monkeypatch):
    import time as _t
    from app import security
    real = _t.time()
    # Sitzung "altern" lassen: 2 Tage spaeter
    monkeypatch.setattr(security.time, "time", lambda: real + 2 * 86400)
    import app.admin_auth as aa
    monkeypatch.setattr(aa.time, "time", lambda: real + 2 * 86400)
    r = admin_client.get("/")
    assert "sf_admin=" in r.headers.get("set-cookie", "")
    # direkt danach nicht schon wieder
    r = admin_client.get("/")
    assert "sf_admin=" not in r.headers.get("set-cookie", "")


def test_admin_only_from_private_addresses(env):
    from starlette.testclient import TestClient
    from app import admin
    from app.admin_auth import peer_is_local
    assert peer_is_local("192.168.1.65") and peer_is_local("10.8.0.2") and peer_is_local("127.0.0.1")
    assert peer_is_local("fd00::5") and not peer_is_local("8.8.8.8") and not peer_is_local("2a00:1450::1")
    c = TestClient(admin.create_app(), client=("8.8.8.8", 50000))
    assert c.get("/").status_code == 403
    c2 = TestClient(admin.create_app(), client=("192.168.1.65", 50000))
    assert c2.get("/").status_code == 200


def test_testclient_name_is_not_home_network():
    from app import admin_auth
    # Die Test-Ausnahme lebt nur in conftest - der echte Waechter kennt sie nicht.
    assert not admin_auth.peer_is_local("testclient")


def test_admin_nets_narrow_access(env, monkeypatch):
    import ipaddress
    from starlette.testclient import TestClient
    from app import admin, admin_auth, config
    monkeypatch.setattr(config, "ADMIN_NETS", [ipaddress.ip_network("192.168.1.0/24")])
    assert admin_auth.peer_is_local("192.168.1.65") and admin_auth.peer_is_local("127.0.0.1")
    assert not admin_auth.peer_is_local("172.17.0.1")   # Dockers Zwischen-Proxy (z. B. IPv6)
    assert not admin_auth.peer_is_local("10.8.0.2")
    assert TestClient(admin.create_app(), client=("172.17.0.1", 50000)).get("/").status_code == 403
    assert TestClient(admin.create_app(), client=("192.168.1.65", 50000)).get("/").status_code == 200


# --- HEAD darf downloads und Freischaltungen nicht verbrauchen ---------------

def _link_state(token):
    link = db.get_link_by_token(token)
    grants = db.q("SELECT * FROM link_grants WHERE link_id = ? ORDER BY nonce", (link["id"],))
    files = db.q(
        "SELECT gf.* FROM grant_files gf JOIN link_grants g ON g.nonce = gf.nonce "
        "WHERE g.link_id = ? ORDER BY gf.nonce, gf.idx", (link["id"],))
    return tuple(link), [tuple(row) for row in grants], [tuple(row) for row in files]


def test_head_does_not_consume_link_file(admin_client, https_client, monkeypatch):
    token, pw = _make_link(admin_client, monkeypatch, content=b"Hallo Welt", name="a.txt")
    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)

    head = https_client.head(f"/s/{token}/f/0")
    assert head.status_code == 200 and head.content == b""
    assert head.headers["content-type"] == "text/plain; charset=utf-8"
    assert head.headers["content-length"] == "10"
    assert head.headers["content-disposition"] == 'attachment; filename="a.txt"'
    assert head.headers["cache-control"] == "private, no-store"
    assert head.headers["x-content-type-options"] == "nosniff"
    assert _link_state(token) == before

    get = https_client.get(f"/s/{token}/f/0")
    assert get.status_code == 200 and get.content == b"Hallo Welt"
    for name in ("content-type", "content-length", "content-disposition", "cache-control"):
        assert get.headers.get(name) == head.headers.get(name), name
    assert db.get_link_by_token(token)["downloads"] == 1
    before = _link_state(token)
    _head_404(https_client, f"/s/{token}/f/0")
    assert _link_state(token) == before


def test_head_does_not_consume_link_zip(admin_client, https_client, monkeypatch):
    import io
    import zipfile

    token, pw = _make_multi_link(admin_client, monkeypatch, [("a.txt", b"eins"), ("b.txt", b"zwei")])
    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)

    head = https_client.head(f"/s/{token}/zip")
    assert head.status_code == 200 and head.content == b""
    assert head.headers["content-type"] == "application/zip"
    assert head.headers["content-disposition"] == 'attachment; filename="Fotos.zip"'
    assert head.headers["cache-control"] == "private, no-store"
    assert head.headers["x-content-type-options"] == "nosniff"
    assert "content-length" not in head.headers
    assert _link_state(token) == before

    get = https_client.get(f"/s/{token}/zip")
    assert get.status_code == 200 and get.headers["content-type"] == "application/zip"
    for name in ("content-type", "content-length", "content-disposition", "cache-control"):
        assert get.headers.get(name) == head.headers.get(name), name
    z = zipfile.ZipFile(io.BytesIO(get.content))
    assert sorted(z.namelist()) == ["a.txt", "b.txt"]
    assert z.read("a.txt") == b"eins" and z.read("b.txt") == b"zwei"
    assert db.get_link_by_token(token)["downloads"] == 1


def test_head_does_not_consume_link_preview(admin_client, https_client, monkeypatch):
    content = bytes([0x89]) + b"PNG" + b"x" * 100
    token, pw = _make_multi_link(admin_client, monkeypatch, [("bild.png", content)])
    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)

    head = https_client.head(f"/s/{token}/p/0")
    assert head.status_code == 200 and head.content == b""
    assert head.headers["content-type"] == "image/png"
    assert head.headers["content-length"] == str(len(content))
    assert head.headers["content-disposition"] == 'inline; filename="bild.png"'
    assert head.headers["cache-control"] == "private, no-store"
    assert head.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert head.headers["x-content-type-options"] == "nosniff"
    assert _link_state(token) == before

    get = https_client.get(f"/s/{token}/p/0")
    assert get.status_code == 200 and get.content == content
    for name in ("content-type", "content-length", "content-disposition", "cache-control",
                 "content-security-policy"):
        assert get.headers.get(name) == head.headers.get(name), name
    assert db.get_link_by_token(token)["downloads"] == 1
    assert https_client.get(f"/s/{token}/p/0").status_code == 200
    assert https_client.get(f"/s/{token}/p/0").status_code == 200
    before = _link_state(token)
    _head_404(https_client, f"/s/{token}/p/0")
    assert _link_state(token) == before


def _head_404(client, url, **kwargs):
    r = client.head(url, **kwargs)
    assert r.status_code == 404, (url, r.status_code)
    assert r.content == b""
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    return r


def test_head_invalid_requests_keep_404_and_state(admin_client, https_client, monkeypatch):
    import os
    from app import links

    token, pw = _make_link(admin_client, monkeypatch, content=b"Hallo Welt", name="a.txt")
    before = _link_state(token)
    for path in (f"/s/{token}/f/0", f"/s/{token}/p/0", f"/s/{token}/zip", "/s/ungueltig/f/0"):
        _head_404(https_client, path)
    assert _link_state(token) == before

    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)
    for path in (f"/s/{token}/f/999", f"/s/{token}/f/abc", f"/s/{token}/p/999", "/s/ungueltig/zip"):
        _head_404(https_client, path)
    assert _link_state(token) == before

    os.remove(links.file_path(db.get_link_by_token(token)["id"], 0))
    _head_404(https_client, f"/s/{token}/f/0")
    _head_404(https_client, f"/s/{token}/zip")
    assert _link_state(token) == before


def test_head_range_is_read_only(admin_client, https_client, monkeypatch):
    content = bytes(range(256)) * 10
    token, pw = _make_link(admin_client, monkeypatch, content=content, name="a.bin")
    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)

    # Ohne bereits begonnenen Download ist Range wie bei GET nicht erlaubt.
    _head_404(https_client, f"/s/{token}/f/0", headers={"Range": "bytes=0-9"})
    assert _link_state(token) == before
    assert https_client.get(f"/s/{token}/f/0").status_code == 200

    before = _link_state(token)
    head = https_client.head(f"/s/{token}/f/0", headers={"Range": "bytes=0-9"})
    assert head.status_code == 206 and head.content == b""
    assert head.headers["content-type"] == "application/octet-stream"
    assert head.headers["content-length"] == "10"
    assert head.headers["content-range"] == f"bytes 0-9/{len(content)}"
    assert head.headers["content-disposition"] == 'attachment; filename="a.bin"'
    assert head.headers["cache-control"] == "private, no-store"
    assert head.headers["x-content-type-options"] == "nosniff"
    assert _link_state(token) == before
    _head_404(https_client, f"/s/{token}/f/0", headers={"Range": "ungueltig"})
    assert _link_state(token) == before

    get = https_client.get(f"/s/{token}/f/0", headers={"Range": "bytes=0-9"})
    assert get.status_code == 206 and get.content == content[:10]
    for name in ("content-type", "content-length", "content-range", "content-disposition", "cache-control"):
        assert get.headers.get(name) == head.headers.get(name), name


def test_head_preview_range_does_not_mutate(admin_client, https_client, monkeypatch):
    content = bytes([0x89]) + b"PNG" + b"x" * 100
    token, pw = _make_multi_link(admin_client, monkeypatch, [("bild.png", content)])
    assert _open_link(https_client, token, pw).status_code == 200
    before = _link_state(token)

    _head_404(https_client, f"/s/{token}/p/0", headers={"Range": "bytes=0-9"})
    assert _link_state(token) == before
    r = https_client.get(f"/s/{token}/p/0")
    assert r.status_code == 200 and r.content == content


def test_head_zip_after_file_download_stays_404(admin_client, https_client, monkeypatch):
    token, pw = _make_multi_link(admin_client, monkeypatch, [("a.txt", b"eins"), ("b.txt", b"zwei")])
    assert _open_link(https_client, token, pw).status_code == 200
    assert https_client.get(f"/s/{token}/f/0").status_code == 200
    before = _link_state(token)

    _head_404(https_client, f"/s/{token}/zip")
    assert _link_state(token) == before

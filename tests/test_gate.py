import time

from starlette.testclient import TestClient

from app import db, gate, public, security

from tests.conftest import basic

OUT = "84.200.1.7"        # Besucher aus dem Internet
HOME = "10.20.0.50"     # Besucher aus dem Heimnetz


def _link(token="tok123"):
    return db.create_link(token, "a.bin", 1, security.hash_device_secret("p"), "", int(time.time()) + 3600, 1)


def _store(name="tom"):
    return db.create_user(name, security.NO_LOGIN, kind="store")


def _proxy(peer="10.20.0.2"):
    return TestClient(public.create_app(), base_url="http://testserver", client=(peer, 50000))


def _ask(c, uri, method="GET", visitor=OUT, **headers):
    h = {"X-Forwarded-Method": method, "X-Forwarded-Uri": uri, "X-Forwarded-For": visitor, **headers}
    return c.get("/_gate", headers=h).status_code


def test_share_link_passes_only_if_it_exists(env):
    _link()
    c = _proxy()
    for uri, method in (("/s/tok123", "GET"), ("/s/tok123", "POST"), ("/s/tok123/f/0", "GET"),
                        ("/s/tok123/p/2", "HEAD"), ("/s/tok123/zip", "GET")):
        assert _ask(c, uri, method) == 204, uri
    assert _ask(c, "/s/falsch") == 403
    assert _ask(c, "/s/tok123/f/0", "POST") == 403
    assert _ask(c, "/s/tok123/irgendwas") == 403


def test_selfstore_device_passes_browser_login_does_not(env):
    _store()
    c = _proxy()
    assert _ask(c, "/apps/catalog.json", **basic("tom", "egal")) == 204   # Passwort prueft SelfFile selbst
    assert _ask(c, "/apps/catalog.json") == 403                            # ohne Anmeldung
    assert _ask(c, "/apps/catalog.json", **basic("unbekannt", "x")) == 403
    db.create_user("max", security.hash_password("geheim-123456"))        # Browser-Freund
    assert _ask(c, "/apps/catalog.json", **basic("max", "geheim-123456")) == 403
    assert _ask(c, "/apps/catalog.json", "POST", **basic("tom", "x")) == 403


def test_outside_everything_else_rejected(env):
    c = _proxy()
    for uri in ("/", "/_login", "/_logout", "/apps", "/wp-login.php", "/_gate",
                "/apps/../secret", "/apps//x", "/%2e%2e/x", "/s/../apps/x"):
        assert _ask(c, uri) == 403, uri
    assert _ask(c, "/_login", "POST") == 403


def test_assets_of_link_page_pass(env):
    c = _proxy()
    for uri in ("/_static/css/app.css", "/_static/app.js", "/robots.txt", "/_health", "/_lang?l=en&next=/s/x"):
        assert _ask(c, uri) == 204, uri
    assert _ask(c, "/_static/app.js", "POST") == 403


def test_home_network_gets_everything(env):
    c = _proxy()
    for uri in ("/", "/_login", "/apps"):
        assert _ask(c, uri, visitor=HOME) == 204
    assert _ask(c, "/_login", "POST", visitor=HOME) == 204
    assert _ask(c, "/", visitor="10.8.0.2") == 204        # VPN


def test_gate_only_answers_home_peer(env):
    c = _proxy(peer=OUT)
    r = c.get("/_gate", headers={"X-Forwarded-Uri": "/", "X-Forwarded-For": HOME})
    assert r.status_code == 404


def test_gate_needs_forwarded_uri(env):
    assert _proxy().get("/_gate", headers={"X-Forwarded-For": OUT}).status_code == 403


def test_real_ip_header_preferred_and_cgnat_is_outside():
    assert gate.visitor_of("10.20.0.2", "10.0.0.1, " + OUT, None) == OUT
    assert gate.visitor_of("10.20.0.2", "1.1.1.1", OUT) == OUT
    assert not gate.is_home("100.64.1.1")
    assert gate.is_home("::ffff:172.16.5.9")

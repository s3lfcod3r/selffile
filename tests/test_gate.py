import ipaddress
import time

import pytest
from starlette.testclient import TestClient

from app import config, db, gate, public, security

from tests.conftest import basic

OUT = "84.200.1.7"          # Besucher aus dem Internet
HOME = "10.20.0.50"         # Besucher aus dem Heimnetz
PROXY = "10.20.0.2"         # eingetragener Reverse-Proxy
FOREIGN = "192.168.1.50"    # privater Absender, aber NICHT als Proxy eingetragen


def _link(token="tok123"):
    return db.create_link(token, "a.bin", 1, security.hash_device_secret("p"), "", int(time.time()) + 3600, 1)


def _store(name="tom"):
    return db.create_user(name, security.NO_LOGIN, kind="store")


def _proxy(peer=PROXY):
    return TestClient(public.create_app(), base_url="http://testserver", client=(peer, 50000))


def _ask(c, uri, method="GET", visitor=OUT, **headers):
    h = {"X-Forwarded-Method": method, "X-Forwarded-Uri": uri, "X-Forwarded-For": visitor, **headers}
    return c.get("/_gate", headers=h).status_code


@pytest.fixture()
def proxy_env(env, monkeypatch):
    """Test-Umgebung mit eingetragener Proxy-Adresse (Produktivbetrieb: TRUSTED_PROXIES)."""
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network("10.20.0.0/24")])
    return env


def test_share_link_passes_only_if_it_exists(proxy_env):
    _link()
    c = _proxy()
    for uri, method in (("/s/tok123", "GET"), ("/s/tok123", "POST"), ("/s/tok123/f/0", "GET"),
                        ("/s/tok123/p/2", "HEAD"), ("/s/tok123/zip", "GET")):
        assert _ask(c, uri, method) == 204, uri
    assert _ask(c, "/s/falsch") == 403
    assert _ask(c, "/s/tok123/f/0", "POST") == 403
    assert _ask(c, "/s/tok123/irgendwas") == 403


def test_selfstore_device_passes_browser_login_does_not(proxy_env):
    _store()
    c = _proxy()
    assert _ask(c, "/apps/catalog.json", **basic("tom", "egal")) == 204   # Passwort prueft SelfFile selbst
    assert _ask(c, "/apps/catalog.json") == 403                            # ohne Anmeldung
    assert _ask(c, "/apps/catalog.json", **basic("unbekannt", "x")) == 403
    db.create_user("max", security.hash_password("geheim-123456"))        # Browser-Freund
    assert _ask(c, "/apps/catalog.json", **basic("max", "geheim-123456")) == 403
    assert _ask(c, "/apps/catalog.json", "POST", **basic("tom", "x")) == 403


def test_outside_everything_else_rejected(proxy_env):
    c = _proxy()
    for uri in ("/", "/_login", "/_logout", "/apps", "/wp-login.php", "/_gate",
                "/apps/../secret", "/apps//x", "/%2e%2e/x", "/s/../apps/x"):
        assert _ask(c, uri) == 403, uri
    assert _ask(c, "/_login", "POST") == 403


def test_assets_of_link_page_pass(proxy_env):
    c = _proxy()
    for uri in ("/_static/css/app.css", "/_static/app.js", "/robots.txt", "/_health", "/_lang?l=en&next=/s/x"):
        assert _ask(c, uri) == 204, uri
    assert _ask(c, "/_static/app.js", "POST") == 403


def test_home_network_gets_everything(proxy_env):
    c = _proxy()
    for uri in ("/", "/_login", "/apps"):
        assert _ask(c, uri, visitor=HOME) == 204
    assert _ask(c, "/_login", "POST", visitor=HOME) == 204
    assert _ask(c, "/", visitor="10.8.0.2") == 204        # VPN


def test_gate_only_answers_trusted_proxy(proxy_env):
    # Oeffentlicher Absender: Gate antwortet nicht.
    c = _proxy(peer=OUT)
    r = c.get("/_gate", headers={"X-Forwarded-Uri": "/", "X-Forwarded-For": HOME})
    assert r.status_code == 404
    # Privater, aber nicht eingetragener Absender: auch mit gefalschten Headern nicht.
    c = _proxy(peer=FOREIGN)
    r = c.get("/_gate", headers={"X-Forwarded-Uri": "/", "X-Forwarded-For": HOME, "X-Real-IP": HOME})
    assert r.status_code == 404


def test_gate_needs_forwarded_uri(proxy_env):
    assert _proxy().get("/_gate", headers={"X-Forwarded-For": OUT}).status_code == 403


def test_gate_requires_valid_visitor_header_from_trusted_proxy(proxy_env):
    c = _proxy()
    base = {"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/"}
    # Ohne gueltigen Besucher-Header darf die private Proxy-Adresse nicht
    # als Heimnetz-Besucher durchgehen.
    assert c.get("/_gate", headers=base).status_code == 404
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": "", "X-Real-IP": ""}).status_code == 404
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": "ungueltig",
                                    "X-Real-IP": "auch-ungueltig"}).status_code == 404
    # Gueltige Header funktionieren dagegen weiterhin.
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": HOME}).status_code == 204
    assert c.get("/_gate", headers={**base, "X-Real-IP": HOME}).status_code == 204


def test_real_ip_header_preferred_and_cgnat_is_outside(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network("10.20.0.0/24")])
    assert gate.visitor_of(PROXY, "10.0.0.1, " + OUT, None) == OUT
    assert gate.visitor_of(PROXY, "1.1.1.1", OUT) == OUT
    assert not gate.is_home("100.64.1.1")
    assert gate.is_home("::ffff:172.16.5.9")


def test_visitor_of_uses_only_last_forwarded_for_entry(proxy_env):
    c = _proxy()
    base = {"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/"}
    external = f"{OUT}, {HOME}, {OUT}"
    local = f"{OUT}, {HOME}"
    invalid = f"{HOME}, ungueltig"

    assert gate.visitor_of(PROXY, external, None) == OUT
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": external}).status_code == 403
    assert gate.visitor_of(PROXY, local, None) == HOME
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": local}).status_code == 204
    assert gate.visitor_of(PROXY, invalid, None) is None
    assert c.get("/_gate", headers={**base, "X-Forwarded-For": invalid}).status_code == 404


def test_visitor_of_rejects_untrusted_peers(monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network("10.20.0.0/24")])
    # Privater, nicht eingetragener Absender kann sich kein Heimnetz aus Headern bauen.
    assert gate.visitor_of(FOREIGN, HOME, HOME) is None
    assert gate.visitor_of(FOREIGN, "1.1.1.1, " + HOME, None) is None
    assert gate.visitor_of(OUT, HOME, None) is None
    assert gate.visitor_of(None, HOME, None) is None
    # Ohne Eintrag ueberhaupt antwortet das Gate niemandem (fail-closed).
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [])
    assert gate.visitor_of(PROXY, HOME, HOME) is None


def test_forged_headers_from_untrusted_proxy_grant_nothing(env, monkeypatch):
    monkeypatch.setattr(config, "TRUSTED_PROXIES", [ipaddress.ip_network("10.20.0.0/24")])
    _link()
    c = _proxy(peer=FOREIGN)
    # Gefalschte Header (XFF und/oder X-Real-IP auf Heimnetz) => Gate schweigt (404),
    # kein Heimnetz-Zugang, auch nicht fuer oeffentliche Pfade.
    for headers in ({"X-Forwarded-For": HOME}, {"X-Real-IP": HOME},
                    {"X-Forwarded-For": "1.1.1.1, " + HOME, "X-Real-IP": HOME}):
        r = c.get("/_gate", headers={"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/", **headers})
        assert r.status_code == 404, headers
    assert _ask(c, "/s/tok123") == 404
    assert _ask(c, "/_static/app.js") == 404
    assert _ask(c, "/", visitor=HOME) == 404


def test_gate_stays_silent_without_trusted_proxies(env):
    # TRUSTED_PROXIES ist leer: selbst der eigentlich vorgesehene Proxy wird nicht beantwortet.
    _link()
    c = _proxy()
    assert _ask(c, "/s/tok123") == 404
    assert _ask(c, "/", visitor=HOME) == 404


def test_trusted_proxy_headers_still_work(proxy_env):
    _link()
    c = _proxy()
    # Externer Besucher ueber dem eingetragener Proxy: nur oeffentliches.
    assert _ask(c, "/s/tok123") == 204
    assert _ask(c, "/") == 403
    # Heimnetz-Besucher ueber demselben Proxy: alles.
    assert _ask(c, "/", visitor=HOME) == 204
    # X-Real-IP hat wie bisher Vorrang.
    assert _ask(c, "/", visitor=OUT, **{"X-Real-IP": HOME}) == 204


def test_options_only_for_public_read_paths(proxy_env):
    _link()
    _store()
    c = _proxy()
    # Geschuetzte und ungueltige Pfade bleiben 403.
    for uri in ("/", "/_login", "/_logout", "/_gate", "/apps", "/wp-login.php",
                "/apps/../secret", "/apps//x", "/%2e%2e/x"):
        assert _ask(c, uri, "OPTIONS") == 403, uri
    # Dateizugriff mit Anmeldung: ein Preflight traegt keine Anmeldung, bleibt gesperrt.
    assert _ask(c, "/apps/catalog.json", "OPTIONS", **basic("tom", "x")) == 403
    assert _ask(c, "/apps/catalog.json", "OPTIONS") == 403
    # Oeffentlich lesbare Pfade: Assets und vorhandene Link-Seiten.
    for uri in ("/_static/css/app.css", "/_static/app.js", "/robots.txt", "/_health", "/_lang",
                "/s/tok123", "/s/tok123/f/0", "/s/tok123/p/2", "/s/tok123/zip"):
        assert _ask(c, uri, "OPTIONS") == 204, uri
    # Nicht existente Links bleiben gesperrt.
    assert _ask(c, "/s/falsch", "OPTIONS") == 403
    assert _ask(c, "/s/tok123/irgendwas", "OPTIONS") == 403


def test_home_network_options_gets_everything(proxy_env):
    c = _proxy()
    for uri in ("/", "/_login", "/_logout", "/_gate", "/apps/../secret"):
        assert _ask(c, uri, "OPTIONS", visitor=HOME) == 204, uri

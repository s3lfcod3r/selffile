import base64
import os
import re

import pytest
from starlette.testclient import TestClient

from app import admin_auth, config, db, security


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(config, "FILES_DIR", str(tmp_path / "files"))
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setattr(config, "SECRET_PATH", str(tmp_path / "secret.key"))
    monkeypatch.setattr(config, "FAIL_LIMIT", 5)
    db.reset_for_tests()
    security.reset_for_tests()
    admin_auth.clear_setup_code()
    # Starlettes TestClient meldet sich als Absender "testclient" (keine IP):
    # nur in Tests als Heimnetz werten, im echten Betrieb gibt es das nicht.
    real = admin_auth.peer_is_local
    monkeypatch.setattr(admin_auth, "peer_is_local", lambda p: p == "testclient" or real(p))
    db.connect()
    yield tmp_path
    db.reset_for_tests()


def setup_form(username="admin", password="geheim-123456") -> dict:
    return {"code": admin_auth.setup_code(), "username": username, "password": password, "password2": password}


@pytest.fixture()
def admin_client(env):
    from app import admin
    c = TestClient(admin.create_app(), base_url="http://testserver")
    r = c.post("/_setup", data=setup_form(), follow_redirects=False)
    assert r.status_code == 303
    return c


@pytest.fixture()
def public_client(env):
    from app import public
    return TestClient(public.create_app(), base_url="http://testserver")


def csrf_of(client) -> str:
    html = client.get("/").text
    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "kein CSRF-Feld"
    return m.group(1)


def basic(user: str, pw: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


def new_friend(admin_client, name: str, share_ids=()) -> str:
    r = admin_client.post("/friends", data={"csrf": csrf_of(admin_client), "name": name,
                                            "shares": [str(s) for s in share_ids]})
    assert r.status_code == 200
    m = re.search(r'id="newpw">([^<]+)<', r.text)
    assert m, "Passwort wurde nicht angezeigt"
    return m.group(1)


def put_file(share: str, name: str, content: bytes) -> None:
    d = os.path.join(config.FILES_DIR, share)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(content)

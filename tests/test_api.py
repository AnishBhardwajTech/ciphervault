import pytest
from conftest import PW
from fastapi.testclient import TestClient

from ciphervault import totp
from ciphervault.api import RateLimiter, SessionStore, create_app
from ciphervault.db import Database


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def client(clock):
    db = Database.connect("sqlite:///:memory:")
    db.init_schema()
    app = create_app(db=db, sessions=SessionStore(300, 1800, clock),
                     login_limiter=RateLimiter(10, 60, clock))
    with TestClient(app) as c:
        yield c
    db.close()


def _login(client, user="anish", pw=PW, **extra):
    return client.post("/api/v1/sessions", json={"username": user, "password": pw, **extra})


def _auth(client, user="anish"):
    client.post("/api/v1/users", json={"username": user, "password": PW})
    token = _login(client, user).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_security_headers(client):
    r = client.get("/api/v1/health")
    assert r.json()["status"] == "ok"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_register_validation(client):
    assert client.post("/api/v1/users", json={"username": "a", "password": "short"}).status_code == 400
    assert client.post("/api/v1/users", json={"username": "a", "password": PW}).status_code == 201
    assert client.post("/api/v1/users", json={"username": "a", "password": PW}).status_code == 400


def test_entry_crud(client):
    h = _auth(client)
    r = client.put("/api/v1/entries/github", json={"secret": "s3cret", "tags": ["dev"]}, headers=h)
    assert r.status_code == 201 and r.json()["created"]
    assert client.put("/api/v1/entries/github", json={"secret": "v2"}, headers=h).status_code == 200
    assert client.get("/api/v1/entries", headers=h).json() == {"entries": ["github"]}
    assert client.get("/api/v1/entries/github", headers=h).json()["secret"] == "v2"
    assert client.get("/api/v1/entries?q=git", headers=h).json() == {"entries": ["github"]}
    assert client.delete("/api/v1/entries/github", headers=h).status_code == 204
    assert client.get("/api/v1/entries/github", headers=h).status_code == 404
    assert client.delete("/api/v1/entries/github", headers=h).status_code == 404


def test_requires_valid_token(client):
    assert client.get("/api/v1/entries").status_code == 401
    bad = {"Authorization": "Bearer not-a-real-token"}
    assert client.get("/api/v1/entries", headers=bad).status_code == 401


def test_users_cannot_see_each_other(client):
    a = _auth(client, "anish")
    client.put("/api/v1/entries/github", json={"secret": "mine"}, headers=a)
    b = _auth(client, "eve")
    assert client.get("/api/v1/entries", headers=b).json() == {"entries": []}
    assert client.get("/api/v1/entries/github", headers=b).status_code == 404


def test_logout_revokes_token(client):
    h = _auth(client)
    assert client.delete("/api/v1/sessions/current", headers=h).status_code == 204
    assert client.get("/api/v1/entries", headers=h).status_code == 401


def test_session_idle_and_absolute_timeout(client, clock):
    h = _auth(client)
    clock.t += 301
    assert client.get("/api/v1/entries", headers=h).status_code == 401
    h = _login(client).json()["token"]
    h = {"Authorization": f"Bearer {h}"}
    for _ in range(7):  # keep it active, but past the 30 minute cap
        clock.t += 290
        client.get("/api/v1/entries", headers=h)
    assert client.get("/api/v1/entries", headers=h).status_code == 401


def test_wrong_password_and_lockout(client):
    client.post("/api/v1/users", json={"username": "anish", "password": PW})
    codes = [_login(client, pw="wrong-password-here").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 401, 423]


def test_login_rate_limited(client, clock):
    statuses = [_login(client, "ghost", "whatever-password").status_code for _ in range(11)]
    assert statuses[:10] == [401] * 10 and statuses[10] == 429
    clock.t += 61
    assert _login(client, "ghost", "whatever-password").status_code == 401


def test_totp_login_flow(client):
    from ciphervault.vault import Vault

    client.post("/api/v1/users", json={"username": "anish", "password": PW})
    db = client.app.state.db
    v = Vault.unlock(db, "anish", PW)
    secret, _ = v.begin_totp_setup()
    import time
    v.confirm_totp(totp.totp(secret, at=time.time() - 30))
    r = _login(client)
    assert r.status_code == 401 and r.json()["detail"] == "totp_required"
    assert _login(client, totp=totp.totp(secret)).status_code == 200


def test_audit_endpoints(client):
    h = _auth(client)
    client.put("/api/v1/entries/github", json={"secret": "x"}, headers=h)
    actions = [e["action"] for e in client.get("/api/v1/audit", headers=h).json()["events"]]
    assert actions[:3] == ["entry_add", "login", "register"]
    assert client.get("/api/v1/audit/verify", headers=h).json()["ok"] is True


def test_generate(client):
    r = client.post("/api/v1/generate", json={"length": 32}).json()
    assert len(r["password"]) == 32 and r["strength"] == "very strong"
    r = client.post("/api/v1/generate", json={"passphrase_words": 7}).json()
    assert len(r["password"].split("-")) == 7 and r["entropy_bits"] > 55
    assert client.post("/api/v1/generate", json={"length": 4}).status_code == 422

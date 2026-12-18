"""Pairing, TOTP, sessions, password change, audit viewer, alerts and request limits."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from nuvora import db, totp
from nuvora.av import ScanResult

from .conftest import PASSWORD, Env, login
from .test_passkeys import expire_reauth


def H(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def token_from(url: str) -> str:
    assert "#pair=" in url  # in the fragment: never sent in a request line
    return url.split("#pair=", 1)[1]


# ---------------------------------------------------------------- pairing


def test_pairing_flow(env: Env):
    csrf = login(env.client)
    r = env.client.post("/api/account/pairing", headers=H(csrf), json={"device_name": "Pixel 9"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["qr"].startswith("data:image/svg+xml")
    assert body["reachable"] is True  # testserver isn't loopback
    token = token_from(body["url"])

    phone = TestClient(env.app)
    r = phone.post("/api/auth/pair", json={"token": token})
    assert r.status_code == 200, r.text
    me = r.json()
    assert me["username"] == "alice" and me["auth_method"] == "pairing"
    assert me["reauth_expires_at"]  # can add a passkey straight away
    assert phone.get("/api/roots").status_code == 200

    # Single use.
    assert TestClient(env.app).post("/api/auth/pair", json={"token": token}).status_code == 401

    sec = env.client.get("/api/account/security").json()
    assert [d["name"] for d in sec["devices"]] == ["Pixel 9"]
    # Removing the device signs the phone out.
    dev = sec["devices"][0]["id"]
    assert env.client.delete(f"/api/account/devices/{dev}", headers=H(csrf)).status_code == 204
    assert phone.get("/api/roots").status_code == 401


def test_pairing_code_expires_and_is_replaced(env: Env):
    csrf = login(env.client)
    first = token_from(env.client.post("/api/account/pairing", headers=H(csrf), json={}).json()["url"])
    second = token_from(env.client.post("/api/account/pairing", headers=H(csrf), json={}).json()["url"])
    assert TestClient(env.app).post("/api/auth/pair", json={"token": first}).status_code == 401
    conn = db.connect(env.settings.db_path)
    conn.execute("UPDATE pairing_codes SET expires_at = ?", (int(time.time()) - 1,))
    conn.commit()
    conn.close()
    assert TestClient(env.app).post("/api/auth/pair", json={"token": second}).status_code == 401


def test_pairing_needs_recent_auth_and_is_rate_limited(env: Env):
    csrf = login(env.client)
    expire_reauth(env)
    r = env.client.post("/api/account/pairing", headers=H(csrf), json={})
    assert r.status_code == 403 and r.json()["detail"] == "reauth_required"
    guesser = TestClient(env.app)
    codes = [guesser.post("/api/auth/pair", json={"token": "x" * 43}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and 429 in codes[5:]


def test_loopback_pairing_url_is_flagged(env: Env):
    csrf = login(env.client)
    env.app.state.settings.public_url = None
    r = env.client.post("/api/account/pairing", headers={**H(csrf), "host": "testserver"}, json={})
    assert r.json()["reachable"] is True
    env.app.state.settings.public_url = "http://localhost:8000"
    try:
        r = env.client.post("/api/account/pairing", headers=H(csrf), json={})
        assert r.json()["reachable"] is False and r.json()["url"].startswith("http://localhost:8000/#pair=")
    finally:
        env.app.state.settings.public_url = None


# ---------------------------------------------------------------- TOTP


def enable_totp(env: Env, csrf: str) -> str:
    setup = env.client.post("/api/account/totp/setup", headers=H(csrf)).json()
    assert setup["uri"].startswith("otpauth://totp/Nuvora:alice?")
    bad = env.client.post("/api/account/totp/enable", headers=H(csrf),
                          json={"handle": setup["handle"], "code": "000000"})
    assert bad.status_code == 400  # typo: may retry with the same handle
    code = totp.code_at(setup["secret"], totp.current_step())
    r = env.client.post("/api/account/totp/enable", headers=H(csrf),
                        json={"handle": setup["handle"], "code": code})
    assert r.status_code == 204, r.text
    return setup["secret"]


def test_totp_required_after_enabling(env: Env):
    csrf = login(env.client)
    secret = enable_totp(env, csrf)
    conn = db.connect(env.settings.db_path)
    stored = conn.execute("SELECT totp_secret FROM users WHERE username = 'alice'").fetchone()[0]
    conn.close()
    assert secret not in stored and stored.startswith(("dpapi:", "plain:"))

    c = TestClient(env.app)
    r = c.post("/api/auth/login", json={"username": "alice", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "totp_required"
    r = c.post("/api/auth/login", json={"username": "alice", "password": PASSWORD, "totp": "123456"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid code"
    # The code used to enable is burnt; use the next step's code.
    nxt = totp.code_at(secret, totp.current_step() + 1)
    r = c.post("/api/auth/login", json={"username": "alice", "password": PASSWORD, "totp": nxt})
    assert r.status_code == 200 and r.json()["auth_method"] == "password+totp"
    # Replay of the same code is refused.
    r = TestClient(env.app).post("/api/auth/login",
                                 json={"username": "alice", "password": PASSWORD, "totp": nxt})
    assert r.status_code == 401


def test_totp_wrong_password_never_reveals_totp(env: Env):
    csrf = login(env.client)
    enable_totp(env, csrf)
    r = TestClient(env.app).post("/api/auth/login", json={"username": "alice", "password": "nope nope nope"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid username or password"


def test_totp_disable_needs_recent_auth(env: Env):
    csrf = login(env.client)
    enable_totp(env, csrf)
    expire_reauth(env)
    assert env.client.delete("/api/account/totp", headers=H(csrf)).status_code == 403
    r = env.client.post("/api/auth/reauth", headers=H(csrf), json={"password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "totp_required"


def test_totp_rfc6238_vector():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
    assert totp.code_at(secret, 59 // 30) == "287082"
    assert totp.code_at(secret, 1111111109 // 30) == "081804"
    assert totp.verify(secret, "287082", 0, now=59) == 1
    assert totp.verify(secret, "287082", 1, now=59) is None  # replay
    assert totp.verify(secret, "28708", 0, now=59) is None


# ---------------------------------------------------------------- sessions and password


def test_sessions_listed_and_revocable(env: Env):
    other = TestClient(env.app)
    login(other)
    csrf = login(env.client)
    sessions = env.client.get("/api/account/security").json()["sessions"]
    assert len(sessions) == 2 and sum(s["current"] for s in sessions) == 1
    victim = next(s["id"] for s in sessions if not s["current"])
    assert env.client.delete(f"/api/account/sessions/{victim}", headers=H(csrf)).status_code == 204
    assert other.get("/api/roots").status_code == 401
    # Bob can't revoke Alice's sessions.
    bob = TestClient(env.app)
    bcsrf = login(bob, "bob")
    mine = next(s["id"] for s in sessions if s["current"])
    assert bob.delete(f"/api/account/sessions/{mine}", headers=H(bcsrf)).status_code == 404


def test_password_change(env: Env):
    other = TestClient(env.app)
    login(other)
    csrf = login(env.client)
    r = env.client.post("/api/account/password", headers=H(csrf),
                        json={"current": "wrong", "new": "a brand new passphrase"})
    assert r.status_code == 401
    r = env.client.post("/api/account/password", headers=H(csrf),
                        json={"current": PASSWORD, "new": "short"})
    assert r.status_code == 400
    r = env.client.post("/api/account/password", headers=H(csrf),
                        json={"current": PASSWORD, "new": "a brand new passphrase"})
    assert r.status_code == 204
    assert env.client.get("/api/roots").status_code == 200  # this session stays
    assert other.get("/api/roots").status_code == 401  # others are signed out
    login(TestClient(env.app), password="a brand new passphrase")


# ---------------------------------------------------------------- audit and alerts


def test_audit_viewer_scoping(env: Env):
    csrf = login(env.client)
    bob = TestClient(env.app)
    bcsrf = login(bob, "bob")
    entries = env.client.get("/api/audit", headers=H(csrf)).json()["entries"]
    assert any(e["username"] == "bob" for e in entries)  # owner sees everyone
    bob_entries = bob.get("/api/audit", headers=H(bcsrf)).json()["entries"]
    assert bob_entries and all(e["username"] in ("bob", None) for e in bob_entries)
    assert all(e["username"] == "bob" or (e["target"] or "").lower() == "bob" for e in bob_entries)


def test_audit_viewer_needs_recent_auth_and_paginates(env: Env):
    csrf = login(env.client)
    for _ in range(3):
        TestClient(env.app).post("/api/auth/login", json={"username": "alice", "password": "x"})
    page = env.client.get("/api/audit?limit=2", headers=H(csrf)).json()
    assert len(page["entries"]) == 2 and page["next_before"]
    page2 = env.client.get(f"/api/audit?limit=2&before={page['next_before']}").json()
    assert page2["entries"][0]["id"] < page["entries"][-1]["id"]
    assert env.client.get("/api/audit?action=auth.login%25").status_code == 200
    expire_reauth(env)
    assert env.client.get("/api/audit").status_code == 403


def test_alerts_and_ack(env: Env):
    TestClient(env.app).post("/api/auth/login", json={"username": "alice", "password": "nope"})
    csrf = login(env.client)
    alerts = env.client.get("/api/alerts").json()["alerts"]
    messages = [a["message"] for a in alerts]
    assert any("Failed sign-in" in m for m in messages)
    assert any("new address" in m for m in messages)
    top = max(a["id"] for a in alerts)
    assert env.client.post("/api/alerts/ack", headers=H(csrf), json={"up_to": top}).status_code == 204
    assert env.client.get("/api/alerts").json()["alerts"] == []
    # Bob doesn't see Alice's alerts.
    bob = TestClient(env.app)
    login(bob, "bob")
    assert all("alice" not in a["message"] for a in bob.get("/api/alerts").json()["alerts"])


# ---------------------------------------------------------------- limits and uploads


def test_json_body_limit(env: Env):
    r = env.client.post("/api/auth/login", content=b"{" + b" " * (70 * 1024) + b"}",
                        headers={"content-type": "application/json"})
    assert r.status_code == 413


@pytest.mark.parametrize("result,status", [(ScanResult.THREAT, 422), (ScanResult.ERROR, 201),
                                           (ScanResult.CLEAN, 201)])
def test_upload_av_scan(env: Env, monkeypatch, result, status):
    import nuvora.api.uploads as up
    env.app.state.settings.upload_av_scan = True
    env.app.state.av_scanner = "fake"
    monkeypatch.setattr(up, "scan_file", lambda scanner, path, timeout: (result, "detail"))
    csrf = login(env.client)
    r = env.client.post("/api/uploads?filename=photo.jpg", content=b"data", headers=H(csrf))
    assert r.status_code == status
    inbox = env.settings.inbox_dir / "alice"
    files = [p.name for p in inbox.iterdir() if p.is_file()]
    assert files == ([] if status == 422 else ["photo.jpg"])


def test_cli_pair_and_devices(env: Env, capsys, monkeypatch):
    from nuvora import cli
    from nuvora.config import Settings
    monkeypatch.setattr(cli, "load_settings", lambda _: env.settings)
    assert cli.main(["pair", "alice"]) == 2  # no public URL
    assert cli.main(["pair", "alice", "--url", "https://laptop.example.ts.net", "--name", "iPhone"]) == 0
    out = capsys.readouterr().out
    url = next(line.strip() for line in out.splitlines() if "#pair=" in line)
    assert url.startswith("https://laptop.example.ts.net/#pair=")
    assert TestClient(env.app).post("/api/auth/pair", json={"token": token_from(url)}).status_code == 200
    assert cli.main(["devices", "list", "alice"]) == 0
    assert "iPhone" in capsys.readouterr().out
    assert isinstance(env.settings, Settings)

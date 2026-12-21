"""Android app sign-in: pairing for a device secret, unlock for a bearer session."""

from __future__ import annotations

import time

from nuvora import admin, db, pairing

from .conftest import Env, login


def _code(env: Env, name: str = "Pixel") -> str:
    conn = db.connect(env.settings.db_path)
    try:
        token, _ = pairing.create_code(conn, admin.user_id(conn, "alice"), name, 10)
    finally:
        conn.close()
    return token


def _paired(env: Env) -> dict:
    r = env.client.post("/api/app/pair", json={"token": _code(env)})
    assert r.status_code == 201, r.text
    return r.json()


def _unlock(env: Env, secret: str):
    return env.client.post("/api/app/unlock", json={"device_secret": secret})


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_pair_then_unlock_then_browse(env: Env) -> None:
    paired = _paired(env)
    assert paired["device_name"] == "Pixel"
    assert len(paired["device_secret"]) >= 40
    assert not env.client.cookies  # nothing ambient: the app sends its token explicitly

    r = _unlock(env, paired["device_secret"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["username"] == "alice" and body["offline_days"] == 30
    assert body["expires_at"] - time.time() > 11 * 3600
    assert "set-cookie" not in r.headers  # the app never gets a cookie

    roots = env.client.get("/api/roots", headers=_auth(body["access_token"]))
    assert roots.status_code == 200 and roots.json()[0]["name"] == "Share"
    f = env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "docs/readme.txt"},
                       headers={**_auth(body["access_token"]), "Range": "bytes=0-1"})
    assert f.status_code == 206 and f.content == b"he"


def test_bearer_needs_no_csrf_token(env: Env) -> None:
    token = _unlock(env, _paired(env)["device_secret"]).json()["access_token"]
    assert env.client.post("/api/app/lock", headers=_auth(token)).status_code == 204
    assert env.client.get("/api/roots", headers=_auth(token)).status_code == 401  # locked


def test_cookie_token_is_not_accepted_as_bearer(env: Env) -> None:
    login(env.client)
    cookie = env.client.cookies.get(env.settings.cookie_name)
    env.client.cookies.clear()
    # Would otherwise skip the CSRF check.
    assert env.client.post("/api/app/lock", headers=_auth(cookie)).status_code == 401


def test_bearer_token_is_not_accepted_as_cookie(env: Env) -> None:
    token = _unlock(env, _paired(env)["device_secret"]).json()["access_token"]
    env.client.cookies.set(env.settings.cookie_name, token)
    assert env.client.get("/api/roots").status_code == 401


def test_new_unlock_ends_the_previous_session(env: Env) -> None:
    secret = _paired(env)["device_secret"]
    first = _unlock(env, secret).json()["access_token"]
    second = _unlock(env, secret).json()["access_token"]
    assert env.client.get("/api/roots", headers=_auth(first)).status_code == 401
    assert env.client.get("/api/roots", headers=_auth(second)).status_code == 200


def test_removed_device_is_told_to_wipe(env: Env) -> None:
    paired = _paired(env)
    token = _unlock(env, paired["device_secret"]).json()["access_token"]
    conn = db.connect(env.settings.db_path)
    try:
        admin.revoke_device(conn, paired["device_id"])
    finally:
        conn.close()
    assert env.client.get("/api/roots", headers=_auth(token)).status_code == 401
    r = _unlock(env, paired["device_secret"])
    assert (r.status_code, r.json()["detail"]) == (401, "device_revoked")


def test_unknown_secret_and_rate_limit(env: Env) -> None:
    r = _unlock(env, "x" * 43)
    assert (r.status_code, r.json()["detail"]) == (401, "device_unknown")
    codes = [_unlock(env, "y" * 43).status_code for _ in range(env.settings.login_max_failures)]
    assert codes[-1] == 429


def test_unpair_from_the_app(env: Env) -> None:
    paired = _paired(env)
    token = _unlock(env, paired["device_secret"]).json()["access_token"]
    assert env.client.post("/api/app/unpair", headers=_auth(token)).status_code == 204
    assert _unlock(env, paired["device_secret"]).json()["detail"] == "device_revoked"


def test_browser_session_cannot_unpair(env: Env) -> None:
    csrf = login(env.client)
    r = env.client.post("/api/app/unpair", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400


def test_pairing_code_is_single_use_across_web_and_app(env: Env) -> None:
    code = _code(env)
    assert env.client.post("/api/app/pair", json={"token": code}).status_code == 201
    assert env.client.post("/api/auth/pair", json={"token": code}).status_code == 401
    assert env.client.post("/api/app/pair", json={"token": code}).status_code == 401


def test_app_devices_show_in_device_list_and_alerts(env: Env) -> None:
    _unlock(env, _paired(env)["device_secret"])
    conn = db.connect(env.settings.db_path)
    try:
        assert [d["name"] for d in admin.list_devices(conn, "alice")] == ["Pixel"]
        actions = [r[0] for r in conn.execute("SELECT action FROM audit_log ORDER BY id")]
    finally:
        conn.close()
    assert "device.paired" in actions and "auth.login" in actions


def test_disabled_user_cannot_unlock(env: Env) -> None:
    secret = _paired(env)["device_secret"]
    conn = db.connect(env.settings.db_path)
    try:
        conn.execute("UPDATE users SET disabled = 1 WHERE username = 'alice'")
        conn.commit()
    finally:
        conn.close()
    assert _unlock(env, secret).json()["detail"] == "device_revoked"

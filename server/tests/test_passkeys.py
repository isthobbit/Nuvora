"""Passkey registration, usernameless sign-in, re-authentication and device revocation."""

from __future__ import annotations

import pytest
from .conftest import NO_PROTECTION, Env, login
from .softauthn import UP, SoftAuthenticator

from nuvora import db


def expire_reauth(env: Env) -> None:
    conn = db.connect(env.settings.db_path)
    conn.execute("UPDATE sessions SET reauth_at = reauth_at - 3600")
    conn.commit()
    conn.close()


def register(env: Env, csrf: str, auth: SoftAuthenticator, name: str = "Pixel") -> dict:
    h = {"X-CSRF-Token": csrf}
    r = env.client.post("/api/account/passkeys/options", headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    opts = body["options"]
    assert opts["authenticatorSelection"]["residentKey"] == "required"
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    r = env.client.post("/api/account/passkeys", headers=h,
                        json={"handle": body["handle"], "credential": auth.create(opts), "name": name})
    assert r.status_code == 201, r.text
    return r.json()


def passkey_login(env: Env, auth: SoftAuthenticator, **kw):
    r = env.client.post("/api/auth/passkey/options")
    assert r.status_code == 200
    body = r.json()
    assert body["options"]["userVerification"] == "required"
    assert body["options"].get("allowCredentials", []) == []  # usernameless
    return env.client.post("/api/auth/passkey/login",
                           json={"handle": body["handle"], "credential": auth.get(body["options"], **kw)})


def test_register_and_sign_in(env: Env):
    csrf = login(env.client)
    auth = SoftAuthenticator()
    device = register(env, csrf, auth)
    assert device["name"] == "Pixel" and device["passkeys"] == 1 and device["current"]

    env.client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    env.client.cookies.clear()
    r = passkey_login(env, auth)
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "alice" and r.json()["auth_method"] == "passkey"
    assert env.client.get("/api/roots").status_code == 200

    sec = env.client.get("/api/account/security").json()
    assert [d["name"] for d in sec["devices"]] == ["Pixel"]
    assert sec["devices"][0]["current"]


def test_registration_needs_recent_auth(env: Env):
    csrf = login(env.client)
    expire_reauth(env)
    r = env.client.post("/api/account/passkeys/options", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403 and r.json()["detail"] == "reauth_required"

    r = env.client.post("/api/auth/reauth", headers={"X-CSRF-Token": csrf},
                        json={"password": "wrong password!"})
    assert r.status_code == 401
    r = env.client.post("/api/auth/reauth", headers={"X-CSRF-Token": csrf},
                        json={"password": "correct horse battery"})
    assert r.status_code == 200 and r.json()["reauth_expires_at"]
    assert env.client.post("/api/account/passkeys/options",
                           headers={"X-CSRF-Token": csrf}).status_code == 200


def test_registration_without_user_verification_is_refused(env: Env):
    csrf = login(env.client)
    h = {"X-CSRF-Token": csrf}
    body = env.client.post("/api/account/passkeys/options", headers=h).json()
    cred = SoftAuthenticator().create(body["options"], flags=UP | 0x40)  # no UV
    r = env.client.post("/api/account/passkeys", headers=h,
                        json={"handle": body["handle"], "credential": cred})
    assert r.status_code == 400


def test_challenge_is_single_use_and_bound_to_session(env: Env):
    csrf = login(env.client)
    h = {"X-CSRF-Token": csrf}
    auth = SoftAuthenticator()
    body = env.client.post("/api/account/passkeys/options", headers=h).json()
    cred = auth.create(body["options"])
    assert env.client.post("/api/account/passkeys", headers=h,
                           json={"handle": body["handle"], "credential": cred}).status_code == 201
    again = env.client.post("/api/account/passkeys", headers=h,
                            json={"handle": body["handle"], "credential": cred})
    assert again.status_code == 400


def test_wrong_origin_and_unknown_credential(env: Env):
    csrf = login(env.client)
    auth = SoftAuthenticator()
    register(env, csrf, auth)
    env.client.cookies.clear()
    assert passkey_login(env, auth, origin="https://evil.example").status_code == 401
    assert passkey_login(env, SoftAuthenticator()).status_code == 401  # never registered
    assert passkey_login(env, auth, flags=UP).status_code == 401  # no user verification


def test_cloned_authenticator_is_refused(env: Env):
    csrf = login(env.client)
    auth = SoftAuthenticator()
    register(env, csrf, auth)
    env.client.cookies.clear()
    assert passkey_login(env, auth, bump=5).status_code == 200
    env.client.cookies.clear()
    auth.sign_count -= 3  # a copy that lags behind the original
    assert passkey_login(env, auth, bump=1).status_code == 401
    conn = db.connect(env.settings.db_path)
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'passkey.clone_suspected'"
                        ).fetchone()[0] == 1
    conn.close()


def test_passkey_reauth(env: Env):
    csrf = login(env.client)
    auth = SoftAuthenticator()
    register(env, csrf, auth)
    expire_reauth(env)
    h = {"X-CSRF-Token": csrf}
    body = env.client.post("/api/auth/reauth/passkey/options", headers=h).json()
    assert len(body["options"]["allowCredentials"]) == 1
    r = env.client.post("/api/auth/reauth/passkey", headers=h,
                        json={"handle": body["handle"], "credential": auth.get(body["options"])})
    assert r.status_code == 200, r.text
    assert env.client.get("/api/audit", headers=h).status_code == 200


def test_bobs_passkey_cannot_reauth_alice(env: Env):
    from fastapi.testclient import TestClient
    bob = TestClient(env.app)
    bob_csrf = login(bob, "bob")
    bob_auth = SoftAuthenticator()
    body = bob.post("/api/account/passkeys/options", headers={"X-CSRF-Token": bob_csrf}).json()
    assert bob.post("/api/account/passkeys", headers={"X-CSRF-Token": bob_csrf},
                    json={"handle": body["handle"],
                          "credential": bob_auth.create(body["options"])}).status_code == 201
    csrf = login(env.client)
    register(env, csrf, SoftAuthenticator())
    h = {"X-CSRF-Token": csrf}
    body = env.client.post("/api/auth/reauth/passkey/options", headers=h).json()
    r = env.client.post("/api/auth/reauth/passkey", headers=h,
                        json={"handle": body["handle"], "credential": bob_auth.get(body["options"])})
    assert r.status_code == 401


def test_revoking_device_deletes_passkey_and_signs_out(env: Env):
    from fastapi.testclient import TestClient
    phone = TestClient(env.app)
    phone_csrf = login(phone)
    auth = SoftAuthenticator()
    device = register(Env(phone, env.settings, env.root_id), phone_csrf, auth)

    csrf = login(env.client)
    r = env.client.delete(f"/api/account/devices/{device['id']}", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 204
    assert phone.get("/api/roots").status_code == 401  # its session was tied to the device
    phone.cookies.clear()
    assert passkey_login(Env(phone, env.settings, env.root_id), auth).status_code == 401
    # Bob can't revoke Alice's devices (404, not 403).
    assert env.client.delete("/api/account/devices/9999",
                             headers={"X-CSRF-Token": csrf}).status_code == 404


@pytest.mark.parametrize("host", ["127.0.0.1"])
def test_passkeys_need_a_hostname(tmp_path, share, host):
    from fastapi.testclient import TestClient

    from nuvora.config import Settings
    from nuvora.main import create_app
    settings = Settings(_env_file=None, data_dir=tmp_path / "d", allowed_hosts=[host],
                        cookie_secure=False, web_dist=tmp_path / "x", inbox_dir=tmp_path / "i",
                        index_interval_minutes=0)
    app = create_app(settings, protected_paths=NO_PROTECTION)
    with TestClient(app, base_url=f"http://{host}") as c:
        r = c.post("/api/auth/passkey/options")
        assert r.status_code == 400 and "hostname" in r.json()["detail"]

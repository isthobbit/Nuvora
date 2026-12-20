from __future__ import annotations

import sqlite3
import time

import pytest

from nuvora import db
from nuvora.config import is_safe_bind

from .conftest import PASSWORD, Env, login


# ------------------------------------------------------------ auth


def test_requires_login(env: Env) -> None:
    assert env.client.get("/api/roots").status_code == 401
    assert env.client.get("/api/auth/me").status_code == 401


def test_bad_password_and_unknown_user_look_identical(env: Env) -> None:
    a = env.client.post("/api/auth/login", json={"username": "alice", "password": "wrong-password"})
    b = env.client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-password"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(env: Env) -> None:
    for _ in range(env.settings.login_max_failures):
        env.client.post("/api/auth/login", json={"username": "alice", "password": "nope-nope-nope"})
    r = env.client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD})
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) > 0


def test_login_sets_hardened_cookie(env: Env) -> None:
    r = env.client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert env.client.get("/api/auth/me").json()["username"] == "alice"


def test_session_token_not_stored_in_plaintext(env: Env) -> None:
    login(env.client)
    token = env.client.cookies.get(env.settings.cookie_name)
    conn = db.connect(env.settings.db_path)
    stored = [r[0] for r in conn.execute("SELECT token_hash FROM sessions")]
    conn.close()
    assert token not in stored


def test_logout_requires_csrf_and_revokes(env: Env) -> None:
    csrf = login(env.client)
    assert env.client.post("/api/auth/logout").status_code == 403
    assert env.client.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert env.client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
    assert env.client.get("/api/auth/me").status_code == 401


def test_idle_session_expires(env: Env) -> None:
    login(env.client)
    conn = db.connect(env.settings.db_path)
    conn.execute("UPDATE sessions SET last_seen_at = ?", (int(time.time()) - 31 * 60,))
    conn.commit()
    conn.close()
    assert env.client.get("/api/auth/me").status_code == 401


# ------------------------------------------------------------ browsing


def test_lists_root_hiding_sensitive_entries(env: Env) -> None:
    login(env.client)
    roots = env.client.get("/api/roots").json()
    assert roots == [{"id": env.root_id, "name": "Share", "access": "read"},
                     {"id": 0, "name": "Uploads", "access": "inbox"}]

    listing = env.client.get(f"/api/roots/{env.root_id}/entries").json()
    names = [e["name"] for e in listing["entries"]]
    assert names[:2] == ["docs", "photos"]            # folders first
    assert ".secret" not in names and "vault.kdbx" not in names


def test_sorting(env: Env) -> None:
    login(env.client)
    r = env.client.get(f"/api/roots/{env.root_id}/entries", params={"sort": "size", "order": "desc"})
    files = [e for e in r.json()["entries"] if e["kind"] == "file"]
    assert [f["name"] for f in files] == ["movie.mp4", "page.svg"]


@pytest.mark.parametrize("path", ["../outside", "../outside/secret.txt", "photos/../../outside",
                                  "photos\\..\\..\\outside", ".secret", "vault.kdbx", "C:/Windows"])
def test_traversal_returns_404(env: Env, path: str) -> None:
    login(env.client)
    assert env.client.get(f"/api/roots/{env.root_id}/entries", params={"path": path}).status_code == 404
    assert env.client.get(f"/api/roots/{env.root_id}/file", params={"path": path}).status_code == 404


def test_denied_access_is_audited(env: Env) -> None:
    login(env.client)
    env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "../outside/secret.txt"})
    conn = db.connect(env.settings.db_path)
    actions = [r[0] for r in conn.execute("SELECT action FROM audit_log")]
    conn.close()
    assert "path.denied" in actions


def test_other_users_cannot_see_ungranted_roots(env: Env) -> None:
    login(env.client, "bob")
    assert [r["id"] for r in env.client.get("/api/roots").json()] == [0]  # only own inbox
    assert env.client.get(f"/api/roots/{env.root_id}/entries").status_code == 404


# ------------------------------------------------------------ downloads


def test_text_file_downloads_as_attachment(env: Env) -> None:
    login(env.client)
    r = env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "docs/readme.txt", "inline": 1})
    assert r.status_code == 200 and r.text == "hello"
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["content-type"] == "application/octet-stream"


def test_image_can_be_inline_and_is_sandboxed(env: Env) -> None:
    login(env.client)
    r = env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "photos/cat.jpg", "inline": 1})
    assert r.headers["content-disposition"].startswith("inline")
    assert r.headers["content-type"] == "image/jpeg"
    assert "sandbox" in r.headers["content-security-policy"]


def test_svg_is_never_inline(env: Env) -> None:
    login(env.client)
    r = env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "page.svg", "inline": 1})
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["x-content-type-options"] == "nosniff"


def test_range_requests_for_video(env: Env) -> None:
    login(env.client)
    r = env.client.get(f"/api/roots/{env.root_id}/file", params={"path": "movie.mp4", "inline": 1},
                       headers={"Range": "bytes=10-19"})
    assert r.status_code == 206
    assert r.content == bytes(range(10, 20))


# ------------------------------------------------------------ hardening


def test_security_headers(env: Env) -> None:
    r = env.client.get("/api/health")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    assert "server" not in r.headers or "uvicorn" not in r.headers["server"].lower()


def test_untrusted_host_rejected(env: Env) -> None:
    assert env.client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_cross_origin_write_blocked(env: Env) -> None:
    r = env.client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD},
                        headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_api_docs_not_exposed(env: Env) -> None:
    for path in ("/docs", "/redoc", "/openapi.json", "/api/docs"):
        assert env.client.get(path).status_code == 404


def test_audit_log_is_append_only(env: Env) -> None:
    login(env.client)
    conn = db.connect(env.settings.db_path)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_log")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_log SET outcome = 'ok'")
    conn.close()


@pytest.mark.parametrize("host,ok", [
    ("127.0.0.1", True), ("localhost", True), ("::1", True),
    ("100.101.102.103", True), ("fd7a:115c:a1e0::1", True),
    ("0.0.0.0", False), ("192.168.1.10", False), ("::", False), ("example.com", False),
])
def test_bind_safety(host: str, ok: bool) -> None:
    assert is_safe_bind(host) is ok


def test_login_ignores_spaces_around_username(env: Env):
    """Phone keyboards add a trailing space after a word ("Escanor ")."""
    r = env.client.post("/api/auth/login", json={"username": "  alice ", "password": PASSWORD})
    assert r.status_code == 200 and r.json()["username"] == "alice"
    r = env.client.post("/api/auth/login", json={"username": "   ", "password": PASSWORD})
    assert r.status_code == 422

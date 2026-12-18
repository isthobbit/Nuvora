"""Administrative operations. Only reachable locally (CLI now, tray app later), never over the API."""

from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path

from nuvora import audit
from nuvora.paths import PathRejected, ProtectedPaths, validate_component, validate_root
from nuvora.security import MIN_PASSWORD_LENGTH, hash_password

# Usernames double as inbox folder names: start and end alphanumeric, no dots-only names.
_USERNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$")
_ROOT_NAME = re.compile(r"^[\w .()-]{1,64}$")


class AdminError(Exception):
    pass


def _check_password(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AdminError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")


def _user_id(conn: sqlite3.Connection, username: str) -> int:
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        raise AdminError(f"no such user: {username}")
    return row["id"]


def create_user(conn: sqlite3.Connection, username: str, password: str, role: str = "member") -> int:
    if not _USERNAME.match(username):
        raise AdminError("username may only contain letters, digits, '.', '_' and '-', "
                         "and must start and end with a letter or digit")
    try:
        validate_component(username)  # e.g. rejects 'CON', 'NUL'
    except PathRejected as exc:
        raise AdminError("that username is reserved by Windows") from exc
    if role not in ("owner", "member"):
        raise AdminError("role must be 'owner' or 'member'")
    _check_password(password)
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), role, int(time.time())),
        )
    except sqlite3.IntegrityError as exc:
        raise AdminError(f"user {username!r} already exists") from exc
    conn.commit()
    audit.record(conn, "admin.user_create", "ok", ip="local", target=username, detail=role)
    return cur.lastrowid


def set_password(conn: sqlite3.Connection, username: str, password: str) -> None:
    _check_password(password)
    uid = _user_id(conn, username)
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), uid))
    conn.commit()
    revoke_sessions(conn, username)
    audit.record(conn, "admin.password_set", "ok", ip="local", target=username)


def add_root(conn: sqlite3.Connection, name: str, path: Path, protected: ProtectedPaths) -> int:
    if not _ROOT_NAME.match(name):
        raise AdminError("folder name may only contain letters, digits, spaces and . _ - ( )")
    try:
        real = validate_root(path, protected)
    except PathRejected as exc:
        raise AdminError(str(exc)) from exc
    try:
        cur = conn.execute(
            "INSERT INTO roots (name, path, created_at) VALUES (?, ?, ?)",
            (name, str(real), int(time.time())),
        )
    except sqlite3.IntegrityError as exc:
        raise AdminError("a shared folder with that name or path already exists") from exc
    conn.commit()
    audit.record(conn, "admin.root_add", "ok", ip="local", target=name, detail=str(real))
    return cur.lastrowid


def remove_root(conn: sqlite3.Connection, name: str) -> None:
    cur = conn.execute("DELETE FROM roots WHERE name = ?", (name,))
    if cur.rowcount == 0:
        raise AdminError(f"no such shared folder: {name}")
    conn.commit()
    audit.record(conn, "admin.root_remove", "ok", ip="local", target=name)


def list_roots(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT id, name, path FROM roots ORDER BY name").fetchall()


def grant(conn: sqlite3.Connection, username: str, root_name: str, access: str = "read") -> None:
    if access not in ("read", "readwrite"):
        raise AdminError("access must be 'read' or 'readwrite'")
    uid = _user_id(conn, username)
    root = conn.execute("SELECT id FROM roots WHERE name = ?", (root_name,)).fetchone()
    if root is None:
        raise AdminError(f"no such shared folder: {root_name}")
    conn.execute(
        "INSERT INTO grants (user_id, root_id, access, created_at) VALUES (?, ?, ?, ?)"
        " ON CONFLICT (user_id, root_id) DO UPDATE SET access = excluded.access",
        (uid, root["id"], access, int(time.time())),
    )
    conn.commit()
    audit.record(conn, "admin.grant", "ok", ip="local", target=f"{username}:{root_name}", detail=access)


def list_devices(conn: sqlite3.Connection, username: str) -> list[sqlite3.Row]:
    uid = _user_id(conn, username)
    return conn.execute(
        "SELECT d.id, d.name, d.created_at, d.last_seen_at,"
        " (SELECT COUNT(*) FROM passkeys p WHERE p.device_id = d.id) AS passkeys"
        " FROM devices d WHERE d.user_id = ? AND d.revoked_at IS NULL ORDER BY d.id", (uid,)).fetchall()


def revoke_device(conn: sqlite3.Connection, device_id: int) -> None:
    now = int(time.time())
    cur = conn.execute("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                       (now, device_id))
    if cur.rowcount == 0:
        raise AdminError(f"no such device: {device_id}")
    conn.execute("DELETE FROM passkeys WHERE device_id = ?", (device_id,))
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                 (now, device_id))
    conn.commit()
    audit.record(conn, "device.revoked", "ok", ip="local", target=str(device_id))


def totp_off(conn: sqlite3.Connection, username: str) -> None:
    uid = _user_id(conn, username)
    conn.execute("UPDATE users SET totp_secret = NULL, totp_last_step = 0 WHERE id = ?", (uid,))
    conn.commit()
    audit.record(conn, "totp.disabled", "ok", actor=uid, ip="local", target=username)


def user_id(conn: sqlite3.Connection, username: str) -> int:
    return _user_id(conn, username)


def revoke_sessions(conn: sqlite3.Connection, username: str | None = None) -> int:
    now = int(time.time())
    if username is None:
        cur = conn.execute("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL", (now,))
    else:
        uid = _user_id(conn, username)
        cur = conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL AND user_id = ?", (now, uid)
        )
    conn.commit()
    audit.record(conn, "admin.sessions_revoke", "ok", ip="local", target=username or "*",
                 detail=str(cur.rowcount))
    return cur.rowcount

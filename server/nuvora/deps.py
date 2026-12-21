"""FastAPI dependencies: database connection and session authentication."""

from __future__ import annotations

import hmac
import sqlite3
import time
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request

from nuvora import db
from nuvora.config import Settings
from nuvora.security import hash_token

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_TOUCH_INTERVAL = 60  # seconds between last_seen_at writes
APP_AUTH_METHOD = "app"  # sessions.auth_method of Android app (bearer) sessions


@dataclass(frozen=True)
class SessionInfo:
    session_id: int
    user_id: int
    username: str
    role: str
    csrf_token: str
    device_id: int | None = None
    reauth_at: int | None = None
    auth_method: str | None = None


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[sqlite3.Connection]:
    conn = db.connect(request.app.state.settings.db_path)
    try:
        yield conn
    finally:
        conn.close()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _bearer(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


def current_session(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> SessionInfo:
    """The session of a browser (cookie) or of the Android app (Authorization: Bearer)."""
    settings: Settings = request.app.state.settings
    bearer = _bearer(request)
    token = bearer or request.cookies.get(settings.cookie_name)
    if not token:
        raise HTTPException(401, "Not signed in")

    now = int(time.time())
    row = conn.execute(
        """
        SELECT s.id, s.user_id, s.csrf_token, s.last_seen_at, s.expires_at, s.device_id,
               s.reauth_at, s.auth_method, u.username, u.role
        FROM sessions s JOIN users u ON u.id = s.user_id
        LEFT JOIN devices d ON d.id = s.device_id
        WHERE s.token_hash = ? AND s.revoked_at IS NULL AND u.disabled = 0
          AND d.revoked_at IS NULL
        """,
        (hash_token(token),),
    ).fetchone()
    if (
        row is None
        # Bearer tokens are only ever issued to the app; never accept a cookie token that way.
        or (bearer is not None) != (row["auth_method"] == APP_AUTH_METHOD)
        or now >= row["expires_at"]
        or now - row["last_seen_at"] > settings.session_idle_minutes * 60
    ):
        raise HTTPException(401, "Session expired")

    # CSRF only exists for credentials the browser attaches by itself (cookies). A bearer
    # token is sent explicitly by the app, so another site can't make a request carry it.
    if bearer is None and request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent.encode(), row["csrf_token"].encode()):
            raise HTTPException(403, "CSRF check failed")

    if now - row["last_seen_at"] >= _TOUCH_INTERVAL:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now, row["id"]))
        if row["device_id"] is not None:
            conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?", (now, row["device_id"]))
        conn.commit()

    return SessionInfo(row["id"], row["user_id"], row["username"], row["role"], row["csrf_token"],
                       row["device_id"], row["reauth_at"], row["auth_method"])


def reauth_expires_at(session: SessionInfo, settings: Settings) -> int | None:
    if session.reauth_at is None:
        return None
    return session.reauth_at + settings.reauth_minutes * 60


def recent_session(request: Request, session: SessionInfo = Depends(current_session)) -> SessionInfo:
    """For sensitive actions: the user must have proved who they are in the last few minutes.

    Stops someone who picks up an unlocked, signed-in phone from adding their own passkey,
    pairing a device, reading the audit log or turning off two-factor sign-in.
    """
    expires = reauth_expires_at(session, request.app.state.settings)
    if expires is None or time.time() >= expires:
        raise HTTPException(403, "reauth_required")
    return session


def require_owner(session: SessionInfo) -> None:
    if session.role != "owner":
        raise HTTPException(403, "Only the owner can do this")

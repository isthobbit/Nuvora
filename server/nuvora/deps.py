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


@dataclass(frozen=True)
class SessionInfo:
    session_id: int
    user_id: int
    username: str
    role: str
    csrf_token: str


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


def current_session(request: Request, conn: sqlite3.Connection = Depends(get_db)) -> SessionInfo:
    settings: Settings = request.app.state.settings
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise HTTPException(401, "Not signed in")

    now = int(time.time())
    row = conn.execute(
        """
        SELECT s.id, s.user_id, s.csrf_token, s.last_seen_at, s.expires_at, u.username, u.role
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.revoked_at IS NULL AND u.disabled = 0
        """,
        (hash_token(token),),
    ).fetchone()
    if (
        row is None
        or now >= row["expires_at"]
        or now - row["last_seen_at"] > settings.session_idle_minutes * 60
    ):
        raise HTTPException(401, "Session expired")

    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent.encode(), row["csrf_token"].encode()):
            raise HTTPException(403, "CSRF check failed")

    if now - row["last_seen_at"] >= _TOUCH_INTERVAL:
        conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now, row["id"]))
        conn.commit()

    return SessionInfo(row["id"], row["user_id"], row["username"], row["role"], row["csrf_token"])

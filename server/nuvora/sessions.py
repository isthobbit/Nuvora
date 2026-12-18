"""Issuing sessions: shared by password, passkey and pairing sign-in."""

from __future__ import annotations

import sqlite3
import time

from fastapi import Request, Response
from pydantic import BaseModel

from nuvora import audit
from nuvora.config import Settings
from nuvora.deps import SessionInfo, client_ip, reauth_expires_at
from nuvora.security import hash_token, new_token


class MeOut(BaseModel):
    username: str
    role: str
    csrf_token: str
    auth_method: str | None = None
    # Until when sensitive actions are allowed without signing in again (epoch seconds).
    reauth_expires_at: int | None = None


def me_out(session: SessionInfo, settings: Settings) -> MeOut:
    return MeOut(username=session.username, role=session.role, csrf_token=session.csrf_token,
                 auth_method=session.auth_method,
                 reauth_expires_at=reauth_expires_at(session, settings))


def issue_session(
    conn: sqlite3.Connection,
    request: Request,
    response: Response,
    settings: Settings,
    user: sqlite3.Row,
    *,
    method: str,
    device_id: int | None = None,
) -> MeOut:
    """Create a fresh session (revoking any presented one) and set the cookie."""
    now = int(time.time())
    ip = client_ip(request)
    # Session fixation defence: always issue a fresh token, revoke any presented one.
    if old := request.cookies.get(settings.cookie_name):
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                     (now, hash_token(old)))

    new_ip = conn.execute(
        "SELECT 1 FROM audit_log WHERE actor_user_id = ? AND action = 'auth.login'"
        " AND outcome = 'ok' AND ip = ? LIMIT 1", (user["id"], ip)).fetchone() is None

    token, csrf = new_token(), new_token()
    max_age = settings.session_absolute_hours * 3600
    cur = conn.execute(
        "INSERT INTO sessions (token_hash, user_id, device_id, csrf_token, created_at, last_seen_at,"
        " expires_at, ip, user_agent, reauth_at, auth_method)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (hash_token(token), user["id"], device_id, csrf, now, now, now + max_age, ip,
         request.headers.get("user-agent", "")[:256], now, method),
    )
    if device_id is not None:
        conn.execute("UPDATE devices SET last_seen_at = ? WHERE id = ?", (now, device_id))
    conn.commit()
    audit.record(conn, "auth.login", "ok", actor=user["id"], ip=ip, target=user["username"],
                 detail=method)
    if new_ip:
        audit.record(conn, "auth.new_ip", "ok", actor=user["id"], ip=ip, target=user["username"],
                     detail=request.headers.get("user-agent", "")[:200])

    response.set_cookie(
        settings.cookie_name, token, max_age=max_age, path="/",
        httponly=True, secure=settings.cookie_secure, samesite="strict",
    )
    session = SessionInfo(cur.lastrowid, user["id"], user["username"], user["role"], csrf,
                          device_id, now, method)
    return me_out(session, settings)

"""Login, logout and current-user endpoints."""

from __future__ import annotations

import sqlite3
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from nuvora import audit
from nuvora.config import Settings
from nuvora.deps import SessionInfo, client_ip, current_session, get_db, get_settings
from nuvora.security import (
    LoginRateLimiter,
    hash_password,
    hash_token,
    needs_rehash,
    new_token,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class MeOut(BaseModel):
    username: str
    role: str
    csrf_token: str


@router.post("/login", response_model=MeOut)
def login(
    body: LoginIn,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    limiter: LoginRateLimiter = request.app.state.limiter
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{body.username.casefold()}")

    if retry := limiter.retry_after(*keys):
        audit.record(conn, "auth.login", "locked", ip=ip, target=body.username)
        raise HTTPException(429, "Too many attempts. Try again later.",
                            headers={"Retry-After": str(retry)})

    user = conn.execute(
        "SELECT id, username, password_hash, role, disabled FROM users WHERE username = ?",
        (body.username,),
    ).fetchone()
    stored = user["password_hash"] if user is not None and not user["disabled"] else None

    if not verify_password(stored, body.password):
        limiter.record_failure(*keys)
        audit.record(conn, "auth.login", "fail", ip=ip, target=body.username)
        raise HTTPException(401, "Invalid username or password")

    limiter.reset(*keys)
    if needs_rehash(stored):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (hash_password(body.password), user["id"]))

    now = int(time.time())
    # Session fixation defence: always issue a fresh token, revoke any presented one.
    if old := request.cookies.get(settings.cookie_name):
        conn.execute("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                     (now, hash_token(old)))

    token, csrf = new_token(), new_token()
    max_age = settings.session_absolute_hours * 3600
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, last_seen_at,"
        " expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (hash_token(token), user["id"], csrf, now, now, now + max_age, ip,
         request.headers.get("user-agent", "")[:256]),
    )
    conn.commit()
    audit.record(conn, "auth.login", "ok", actor=user["id"], ip=ip, target=user["username"])

    response.set_cookie(
        settings.cookie_name, token, max_age=max_age, path="/",
        httponly=True, secure=settings.cookie_secure, samesite="strict",
    )
    return MeOut(username=user["username"], role=user["role"], csrf_token=csrf)


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (int(time.time()), session.session_id))
    conn.commit()
    audit.record(conn, "auth.logout", "ok", actor=session.user_id, ip=client_ip(request))
    response = Response(status_code=204)
    response.delete_cookie(settings.cookie_name, path="/", secure=settings.cookie_secure,
                           httponly=True, samesite="strict")
    return response


@router.get("/me", response_model=MeOut)
def me(session: SessionInfo = Depends(current_session)) -> MeOut:
    return MeOut(username=session.username, role=session.role, csrf_token=session.csrf_token)

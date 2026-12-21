"""The Android app's sign-in: pair once with a QR code, then unlock with a device secret.

The app keeps the device secret in Android's Keystore behind biometrics, so every unlock
needs the owner's fingerprint (or screen lock). An unlock returns a bearer session that
the app keeps in memory only. Removing the device on the laptop or in the web UI makes
the secret worthless; the app is told so on its next unlock and wipes its offline files.
"""

from __future__ import annotations

import sqlite3
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from nuvora import audit
from nuvora.api.auth import USER_COLUMNS, _check_locked, _limiter, redeem_pairing
from nuvora.config import Settings
from nuvora.deps import (APP_AUTH_METHOD, SessionInfo, client_ip, current_session, get_db,
                         get_settings)
from nuvora.security import hash_token, new_token
from nuvora.sessions import issue_app_session

router = APIRouter(prefix="/api/app", tags=["app"])

# 401 details the app acts on. Anything else is a temporary problem: keep the files.
DEVICE_REVOKED = "device_revoked"  # removed by the owner: wipe offline files and keys
DEVICE_UNKNOWN = "device_unknown"  # secret matches nothing (e.g. server reinstalled): wipe too


class AppPairIn(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class AppPairOut(BaseModel):
    device_id: int
    device_name: str
    device_secret: str


class UnlockIn(BaseModel):
    device_secret: str = Field(min_length=20, max_length=128)


class UnlockOut(BaseModel):
    access_token: str
    expires_at: int
    username: str
    device_name: str
    # Offline files stay readable this long without reaching the server, then the app wipes them.
    offline_days: int


@router.post("/pair", response_model=AppPairOut, status_code=201)
def pair(
    body: AppPairIn,
    request: Request,
    conn: sqlite3.Connection = Depends(get_db),
) -> AppPairOut:
    """Redeem a pairing code for a device secret. The app then unlocks with it."""
    user, device_id = redeem_pairing(conn, request, body.token, None)
    secret = new_token()
    conn.execute("INSERT INTO app_devices (device_id, secret_hash, created_at) VALUES (?, ?, ?)",
                 (device_id, hash_token(secret), int(time.time())))
    conn.commit()
    name = conn.execute("SELECT name FROM devices WHERE id = ?", (device_id,)).fetchone()["name"]
    return AppPairOut(device_id=device_id, device_name=name, device_secret=secret)


@router.post("/unlock", response_model=UnlockOut)
def unlock(
    body: UnlockIn,
    request: Request,
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UnlockOut:
    ip = client_ip(request)
    key = f"ip:{ip}"
    _check_locked(request, conn, "app.unlock", None, key)
    row = conn.execute(
        "SELECT a.device_id, d.name, d.revoked_at, d.user_id, u.disabled"
        " FROM app_devices a JOIN devices d ON d.id = a.device_id JOIN users u ON u.id = d.user_id"
        " WHERE a.secret_hash = ?", (hash_token(body.device_secret),)).fetchone()
    if row is None:
        _limiter(request).record_failure(key)
        audit.record(conn, "app.unlock", "fail", ip=ip)
        raise HTTPException(401, DEVICE_UNKNOWN)
    if row["revoked_at"] is not None or row["disabled"]:
        audit.record(conn, "app.unlock", "revoked", actor=row["user_id"], ip=ip,
                     target=row["name"], detail=f"device {row['device_id']}")
        raise HTTPException(401, DEVICE_REVOKED)
    _limiter(request).reset(key)
    user = conn.execute(f"SELECT {USER_COLUMNS} FROM users WHERE id = ?",
                        (row["user_id"],)).fetchone()
    token, expires = issue_app_session(conn, request, settings, user, row["device_id"])
    return UnlockOut(access_token=token, expires_at=expires, username=user["username"],
                     device_name=row["name"], offline_days=settings.app_offline_days)


@router.post("/lock", status_code=204)
def lock(
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> None:
    """End this app session now (the app locked itself or went to the background)."""
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                 (int(time.time()), session.session_id))
    conn.commit()


@router.post("/unpair", status_code=204)
def unpair(
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> None:
    """Sign this app out for good: its device is removed, as if from the device list."""
    if session.auth_method != APP_AUTH_METHOD or session.device_id is None:
        raise HTTPException(400, "Only the app can unpair itself")
    now = int(time.time())
    name = conn.execute("SELECT name FROM devices WHERE id = ?", (session.device_id,)).fetchone()
    conn.execute("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                 (now, session.device_id))
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                 (now, session.device_id))
    conn.commit()
    audit.record(conn, "device.revoked", "ok", actor=session.user_id, ip=client_ip(request),
                 target=name["name"] if name else None, detail=f"device {session.device_id} (app)")

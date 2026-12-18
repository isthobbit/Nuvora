"""Your account's security: devices, passkeys, sessions, pairing, TOTP and password."""

from __future__ import annotations

import secrets
import sqlite3
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from webauthn import generate_registration_options, verify_registration_response
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from nuvora import audit, dpapi, totp
from nuvora.api.auth import USER_COLUMNS, OptionsOut, clean_device_name
from nuvora.challenges import ChallengeStore
from nuvora.config import Settings
from nuvora.deps import (
    SessionInfo,
    client_ip,
    current_session,
    get_db,
    get_settings,
    reauth_expires_at,
    recent_session,
)
from nuvora.mfa import RP_NAME, options_json, parse_credential, relying_party
from nuvora.pairing import LOOPBACK_HOSTS, create_code, is_reachable_from_phone, pairing_url
from nuvora.qr import svg_data_uri
from nuvora.security import MIN_PASSWORD_LENGTH, hash_password, verify_password

router = APIRouter(prefix="/api/account", tags=["account"])


class DeviceOut(BaseModel):
    id: int
    name: str
    created_at: int
    last_seen_at: int | None
    passkeys: int
    current: bool


class SessionOut(BaseModel):
    id: int
    created_at: int
    last_seen_at: int
    ip: str | None
    user_agent: str | None
    auth_method: str | None
    device_name: str | None
    current: bool


class SecurityOut(BaseModel):
    totp_enabled: bool
    devices: list[DeviceOut]
    sessions: list[SessionOut]
    reauth_expires_at: int | None


class RegisterIn(BaseModel):
    handle: str = Field(min_length=1, max_length=64)
    credential: dict[str, Any]
    name: str | None = Field(default=None, max_length=64)


class PairingIn(BaseModel):
    device_name: str | None = Field(default=None, max_length=64)


class PairingOut(BaseModel):
    url: str
    qr: str
    expires_at: int
    reachable: bool


class TotpSetupOut(BaseModel):
    handle: str
    secret: str
    uri: str
    qr: str


class TotpEnableIn(BaseModel):
    handle: str = Field(min_length=1, max_length=64)
    code: str = Field(min_length=1, max_length=16)


class PasswordIn(BaseModel):
    current: str = Field(min_length=1, max_length=1024)
    new: str = Field(min_length=1, max_length=1024)


def _challenges(request: Request) -> ChallengeStore:
    return request.app.state.challenges


def _take(request: Request, handle: str, purpose: str, session: SessionInfo) -> dict[str, Any]:
    state = _challenges(request).take(handle, purpose)
    if state is None or state["session"] != session.session_id:
        raise HTTPException(400, "This request expired. Start again.")
    return state


@router.get("/security", response_model=SecurityOut)
def security_overview(
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> SecurityOut:
    now = int(time.time())
    user = conn.execute("SELECT totp_secret FROM users WHERE id = ?", (session.user_id,)).fetchone()
    devices = conn.execute(
        "SELECT d.id, d.name, d.created_at, d.last_seen_at,"
        " (SELECT COUNT(*) FROM passkeys p WHERE p.device_id = d.id) AS passkeys"
        " FROM devices d WHERE d.user_id = ? AND d.revoked_at IS NULL"
        " ORDER BY COALESCE(d.last_seen_at, d.created_at) DESC", (session.user_id,)).fetchall()
    sessions = conn.execute(
        "SELECT s.id, s.created_at, s.last_seen_at, s.ip, s.user_agent, s.auth_method, d.name"
        " FROM sessions s LEFT JOIN devices d ON d.id = s.device_id"
        " WHERE s.user_id = ? AND s.revoked_at IS NULL AND s.expires_at > ?"
        " AND s.last_seen_at > ? AND d.revoked_at IS NULL ORDER BY s.last_seen_at DESC",
        (session.user_id, now, now - settings.session_idle_minutes * 60)).fetchall()
    return SecurityOut(
        totp_enabled=bool(user["totp_secret"]),
        devices=[DeviceOut(id=d["id"], name=d["name"], created_at=d["created_at"],
                           last_seen_at=d["last_seen_at"], passkeys=d["passkeys"],
                           current=d["id"] == session.device_id) for d in devices],
        sessions=[SessionOut(id=s["id"], created_at=s["created_at"], last_seen_at=s["last_seen_at"],
                             ip=s["ip"], user_agent=s["user_agent"], auth_method=s["auth_method"],
                             device_name=s["name"], current=s["id"] == session.session_id)
                  for s in sessions],
        reauth_expires_at=reauth_expires_at(session, settings),
    )


# ---------------------------------------------------------------- passkeys


@router.post("/passkeys/options", response_model=OptionsOut)
def passkey_register_options(
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> OptionsOut:
    rp_id, _ = relying_party(request)
    row = conn.execute("SELECT webauthn_id FROM users WHERE id = ?", (session.user_id,)).fetchone()
    user_handle = row["webauthn_id"]
    if user_handle is None:
        # Random, not the user id: the handle is stored on the authenticator.
        user_handle = secrets.token_bytes(32)
        conn.execute("UPDATE users SET webauthn_id = ? WHERE id = ?", (user_handle, session.user_id))
        conn.commit()
    existing = conn.execute("SELECT credential_id FROM passkeys WHERE user_id = ? AND rp_id = ?",
                            (session.user_id, rp_id)).fetchall()
    opts = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_name=session.username,
        user_id=user_handle,
        user_display_name=session.username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=r["credential_id"]) for r in existing],
    )
    handle = _challenges(request).put(
        "register", {"challenge": opts.challenge, "rp_id": rp_id, "session": session.session_id})
    return OptionsOut(handle=handle, options=options_json(opts))


@router.post("/passkeys", response_model=DeviceOut, status_code=201)
def passkey_register(
    body: RegisterIn,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> DeviceOut:
    state = _take(request, body.handle, "register", session)
    rp_id, origins = relying_party(request)
    if rp_id != state["rp_id"]:
        raise HTTPException(400, "This request expired. Start again.")
    ip = client_ip(request)
    try:
        verified = verify_registration_response(
            credential=parse_credential(body.credential),
            expected_challenge=state["challenge"],
            expected_rp_id=rp_id,
            expected_origin=origins,
            require_user_verification=True,
        )
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - webauthn raises several exception types
        audit.record(conn, "passkey.added", "fail", actor=session.user_id, ip=ip, detail=str(exc))
        raise HTTPException(400, "The passkey could not be verified") from None

    now = int(time.time())
    device_id = session.device_id
    if device_id is None:
        name = clean_device_name(body.name, "Passkey")
        device_id = conn.execute("INSERT INTO devices (user_id, name, created_at, last_seen_at)"
                                 " VALUES (?, ?, ?, ?)", (session.user_id, name, now, now)).lastrowid
        # This browser session now belongs to the device: removing the device signs it out.
        conn.execute("UPDATE sessions SET device_id = ? WHERE id = ?", (device_id, session.session_id))
    transports = (body.credential.get("response") or {}).get("transports") or []
    try:
        conn.execute(
            "INSERT INTO passkeys (user_id, device_id, credential_id, public_key, sign_count, rp_id,"
            " transports, backed_up, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (session.user_id, device_id, verified.credential_id, verified.credential_public_key,
             verified.sign_count, rp_id,
             ",".join(t for t in transports if isinstance(t, str))[:200],
             int(verified.credential_backed_up), now))
    except sqlite3.IntegrityError:
        conn.rollback()
        raise HTTPException(409, "That passkey is already registered") from None
    conn.commit()
    device = conn.execute("SELECT id, name, created_at, last_seen_at FROM devices WHERE id = ?",
                          (device_id,)).fetchone()
    audit.record(conn, "passkey.added", "ok", actor=session.user_id, ip=ip, target=device["name"],
                 detail=f"device {device_id}, {rp_id}")
    count = conn.execute("SELECT COUNT(*) FROM passkeys WHERE device_id = ?", (device_id,)).fetchone()[0]
    return DeviceOut(id=device["id"], name=device["name"], created_at=device["created_at"],
                     last_seen_at=device["last_seen_at"], passkeys=count, current=True)


# ---------------------------------------------------------------- devices and sessions


@router.delete("/devices/{device_id}", status_code=204)
def revoke_device(
    device_id: int,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    device = conn.execute("SELECT name FROM devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                          (device_id, session.user_id)).fetchone()
    if device is None:
        raise HTTPException(404, "Not found")
    now = int(time.time())
    conn.execute("UPDATE devices SET revoked_at = ? WHERE id = ?", (now, device_id))
    conn.execute("DELETE FROM passkeys WHERE device_id = ?", (device_id,))
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
                 (now, device_id))
    conn.commit()
    audit.record(conn, "device.revoked", "ok", actor=session.user_id, ip=client_ip(request),
                 target=device["name"], detail=f"device {device_id}")
    return Response(status_code=204)


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(
    session_id: int,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    cur = conn.execute("UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?"
                       " AND revoked_at IS NULL", (int(time.time()), session_id, session.user_id))
    conn.commit()
    if cur.rowcount == 0:
        raise HTTPException(404, "Not found")
    audit.record(conn, "session.revoked", "ok", actor=session.user_id, ip=client_ip(request),
                 target=str(session_id))
    return Response(status_code=204)


@router.post("/pairing", response_model=PairingOut, status_code=201)
def create_pairing(
    body: PairingIn,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> PairingOut:
    name = clean_device_name(body.device_name, "Phone")
    token, expires = create_code(conn, session.user_id, name, settings.pairing_minutes,
                                 ip=client_ip(request))
    if settings.public_url:
        base = settings.public_url
    else:
        host = request.headers.get("host", "")
        hostname = (request.url.hostname or "").lower()
        scheme = request.url.scheme if hostname in LOOPBACK_HOSTS else "https"
        base = f"{scheme}://{host}"
    url = pairing_url(base, token)
    return PairingOut(url=url, qr=svg_data_uri(url), expires_at=expires,
                      reachable=is_reachable_from_phone(base))


# ---------------------------------------------------------------- TOTP


@router.post("/totp/setup", response_model=TotpSetupOut)
def totp_setup(
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> TotpSetupOut:
    if conn.execute("SELECT totp_secret FROM users WHERE id = ?",
                    (session.user_id,)).fetchone()["totp_secret"]:
        raise HTTPException(409, "Authenticator-app codes are already on")
    secret = totp.new_secret()
    handle = _challenges(request).put("totp", {"secret": secret, "session": session.session_id})
    uri = totp.provisioning_uri(secret, session.username)
    return TotpSetupOut(handle=handle, secret=secret, uri=uri, qr=svg_data_uri(uri))


@router.post("/totp/enable", status_code=204)
def totp_enable(
    body: TotpEnableIn,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    state = _take(request, body.handle, "totp", session)
    step = totp.verify(state["secret"], body.code, 0)
    if step is None:
        attempts = state.get("attempts", 0) + 1
        if attempts < 5:  # allow typos without rescanning the QR code
            _challenges(request).put("totp", {**state, "attempts": attempts}, handle=body.handle)
            raise HTTPException(400, "That code didn't match. Check the time on your phone and try again.")
        raise HTTPException(400, "Too many wrong codes. Start the setup again.")
    conn.execute("UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE id = ?",
                 (dpapi.protect(state["secret"].encode()), step, session.user_id))
    conn.commit()
    audit.record(conn, "totp.enabled", "ok", actor=session.user_id, ip=client_ip(request))
    return Response(status_code=204)


@router.delete("/totp", status_code=204)
def totp_disable(
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    conn.execute("UPDATE users SET totp_secret = NULL, totp_last_step = 0 WHERE id = ?",
                 (session.user_id,))
    conn.commit()
    audit.record(conn, "totp.disabled", "ok", actor=session.user_id, ip=client_ip(request))
    return Response(status_code=204)


# ---------------------------------------------------------------- password


@router.post("/password", status_code=204)
def change_password(
    body: PasswordIn,
    request: Request,
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{session.username.casefold()}")
    limiter = request.app.state.limiter
    if retry := limiter.retry_after(*keys):
        raise HTTPException(429, "Too many attempts. Try again later.",
                            headers={"Retry-After": str(retry)})
    user = conn.execute(f"SELECT {USER_COLUMNS} FROM users WHERE id = ?",
                        (session.user_id,)).fetchone()
    if not verify_password(user["password_hash"], body.current):
        limiter.record_failure(*keys)
        audit.record(conn, "password.changed", "fail", actor=session.user_id, ip=ip)
        raise HTTPException(401, "Your current password didn't match")
    if len(body.new) < MIN_PASSWORD_LENGTH:
        raise HTTPException(400, f"Use at least {MIN_PASSWORD_LENGTH} characters")
    now = int(time.time())
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                 (hash_password(body.new), session.user_id))
    # Everyone else using the old password is signed out; this session stays.
    conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ?"
                 " AND revoked_at IS NULL", (now, session.user_id, session.session_id))
    conn.commit()
    audit.record(conn, "password.changed", "ok", actor=session.user_id, ip=ip)
    return Response(status_code=204)

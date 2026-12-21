"""Sign-in (password + optional TOTP, passkey, device pairing), re-authentication and logout."""

from __future__ import annotations

import sqlite3
import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, StringConstraints
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    verify_authentication_response,
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

from nuvora import audit
from nuvora.challenges import ChallengeStore
from nuvora.config import Settings
from nuvora.deps import SessionInfo, client_ip, current_session, get_db, get_settings
from nuvora.mfa import check_totp, options_json, parse_credential, relying_party, user_has_totp
from nuvora.security import LoginRateLimiter, hash_password, hash_token, needs_rehash, verify_password
from nuvora.sessions import MeOut, issue_session, me_out

router = APIRouter(prefix="/api/auth", tags=["auth"])

USER_COLUMNS = "id, username, password_hash, role, disabled, totp_secret, totp_last_step"


class LoginIn(BaseModel):
    # Phone keyboards often add a trailing space after a word; usernames never contain one.
    username: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    password: str = Field(min_length=1, max_length=1024)
    totp: str | None = Field(default=None, max_length=16)


class ReauthIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    totp: str | None = Field(default=None, max_length=16)


class PasskeyIn(BaseModel):
    handle: str = Field(min_length=1, max_length=64)
    credential: dict[str, Any]


class PairIn(BaseModel):
    token: str = Field(min_length=20, max_length=128)
    device_name: str | None = Field(default=None, max_length=64)


class OptionsOut(BaseModel):
    handle: str
    options: dict[str, Any]


def _limiter(request: Request) -> LoginRateLimiter:
    return request.app.state.limiter


def _challenges(request: Request) -> ChallengeStore:
    return request.app.state.challenges


def _check_locked(request: Request, conn: sqlite3.Connection, action: str, target: str | None,
                  *keys: str) -> None:
    if retry := _limiter(request).retry_after(*keys):
        audit.record(conn, action, "locked", ip=client_ip(request), target=target)
        raise HTTPException(429, "Too many attempts. Try again later.",
                            headers={"Retry-After": str(retry)})


def clean_device_name(raw: str | None, fallback: str = "Device") -> str:
    name = "".join(ch for ch in (raw or "") if ch.isprintable()).strip()[:64]
    return name or fallback


# ---------------------------------------------------------------- password


@router.post("/login", response_model=MeOut)
def login(
    body: LoginIn,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    limiter = _limiter(request)
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{body.username.casefold()}")
    _check_locked(request, conn, "auth.login", body.username, *keys)

    user = conn.execute(f"SELECT {USER_COLUMNS} FROM users WHERE username = ?",
                        (body.username,)).fetchone()
    stored = user["password_hash"] if user is not None and not user["disabled"] else None

    if not verify_password(stored, body.password):
        limiter.record_failure(*keys)
        audit.record(conn, "auth.login", "fail", ip=ip, target=body.username)
        raise HTTPException(401, "Invalid username or password")

    method = "password"
    if user_has_totp(user):
        if not body.totp:
            # The password was right; ask for the second factor. Not counted as a failure.
            raise HTTPException(401, "totp_required")
        if not check_totp(conn, user, body.totp):
            limiter.record_failure(*keys)
            audit.record(conn, "auth.login", "fail", ip=ip, target=body.username, detail="totp")
            raise HTTPException(401, "Invalid code")
        method = "password+totp"

    limiter.reset(*keys)
    if needs_rehash(stored):
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (hash_password(body.password), user["id"]))
    return issue_session(conn, request, response, settings, user, method=method)


# ---------------------------------------------------------------- passkeys


def _verify_assertion(
    conn: sqlite3.Connection,
    request: Request,
    state: dict[str, Any] | None,
    credential: dict[str, Any],
    user_id: int | None = None,
) -> sqlite3.Row:
    """Check a WebAuthn assertion; returns the passkey row joined with its user. Raises ValueError."""
    if state is None:
        raise ValueError("unknown or expired challenge")
    rp_id, origins = relying_party(request)
    if rp_id != state["rp_id"]:
        raise ValueError("host changed during sign-in")
    credential = parse_credential(credential)
    try:
        cred_id = base64url_to_bytes(credential["rawId"])
    except Exception as exc:  # noqa: BLE001 - any decoding problem is a bad credential
        raise ValueError("bad credential id") from exc

    row = conn.execute(
        f"SELECT p.id AS passkey_id, p.public_key, p.sign_count, p.device_id,"
        f" {', '.join('u.' + c for c in USER_COLUMNS.split(', '))}, u.webauthn_id"
        " FROM passkeys p JOIN users u ON u.id = p.user_id JOIN devices d ON d.id = p.device_id"
        " WHERE p.credential_id = ? AND p.rp_id = ? AND u.disabled = 0 AND d.revoked_at IS NULL",
        (cred_id, rp_id),
    ).fetchone()
    if row is None or (user_id is not None and row["id"] != user_id):
        raise ValueError("passkey not registered")

    handle = (credential.get("response") or {}).get("userHandle")
    if handle and row["webauthn_id"] and base64url_to_bytes(handle) != row["webauthn_id"]:
        raise ValueError("user handle mismatch")

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=state["challenge"],
            expected_rp_id=rp_id,
            expected_origin=origins,
            credential_public_key=row["public_key"],
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
    except Exception as exc:  # noqa: BLE001 - webauthn raises several exception types
        if "sign count" in str(exc).lower():
            audit.record(conn, "passkey.clone_suspected", "denied", actor=row["id"],
                         ip=client_ip(request), target=str(row["passkey_id"]), detail=str(exc))
        raise ValueError(str(exc)) from exc

    conn.execute("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
                 (verified.new_sign_count, int(time.time()), row["passkey_id"]))
    conn.commit()
    return row


@router.post("/passkey/options", response_model=OptionsOut)
def passkey_login_options(request: Request) -> OptionsOut:
    rp_id, _ = relying_party(request)
    # Usernameless: no allowCredentials list, the authenticator offers its own passkeys.
    opts = generate_authentication_options(rp_id=rp_id,
                                           user_verification=UserVerificationRequirement.REQUIRED)
    handle = _challenges(request).put("login", {"challenge": opts.challenge, "rp_id": rp_id})
    return OptionsOut(handle=handle, options=options_json(opts))


@router.post("/passkey/login", response_model=MeOut)
def passkey_login(
    body: PasskeyIn,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    ip = client_ip(request)
    key = f"ip:{ip}"
    _check_locked(request, conn, "auth.passkey", None, key)
    state = _challenges(request).take(body.handle, "login")
    try:
        row = _verify_assertion(conn, request, state, body.credential)
    except ValueError as exc:
        _limiter(request).record_failure(key)
        audit.record(conn, "auth.passkey", "fail", ip=ip, detail=str(exc))
        raise HTTPException(401, "Passkey not recognised") from None
    _limiter(request).reset(key)
    return issue_session(conn, request, response, settings, row, method="passkey",
                         device_id=row["device_id"])


# ---------------------------------------------------------------- pairing


@router.post("/pair", response_model=MeOut)
def pair(
    body: PairIn,
    request: Request,
    response: Response,
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    """Redeem a one-time pairing code (from the QR shown on the laptop) for a device session."""
    user, device_id = redeem_pairing(conn, request, body.token, body.device_name)
    return issue_session(conn, request, response, settings, user, method="pairing",
                         device_id=device_id)


def redeem_pairing(conn: sqlite3.Connection, request: Request, token: str,
                   device_name: str | None) -> tuple[sqlite3.Row, int]:
    """Use up a pairing code and create its device. Returns (user, device_id)."""
    ip = client_ip(request)
    key = f"ip:{ip}"
    _check_locked(request, conn, "auth.pair", None, key)
    now = int(time.time())
    code = conn.execute(
        "SELECT c.id, c.device_name, u.id AS user_id FROM pairing_codes c"
        " JOIN users u ON u.id = c.user_id"
        " WHERE c.token_hash = ? AND c.used_at IS NULL AND c.expires_at > ? AND u.disabled = 0",
        (hash_token(token), now),
    ).fetchone()
    # Single use, even under concurrent redemption.
    if code is None or conn.execute(
        "UPDATE pairing_codes SET used_at = ? WHERE id = ? AND used_at IS NULL", (now, code["id"])
    ).rowcount != 1:
        conn.rollback()
        _limiter(request).record_failure(key)
        audit.record(conn, "auth.pair", "fail", ip=ip)
        raise HTTPException(401, "This pairing code is invalid, used or expired")

    name = clean_device_name(device_name, code["device_name"])
    device_id = conn.execute("INSERT INTO devices (user_id, name, created_at) VALUES (?, ?, ?)",
                             (code["user_id"], name, now)).lastrowid
    conn.commit()
    user = conn.execute(f"SELECT {USER_COLUMNS} FROM users WHERE id = ?",
                        (code["user_id"],)).fetchone()
    audit.record(conn, "device.paired", "ok", actor=user["id"], ip=ip, target=name,
                 detail=f"device {device_id}")
    _limiter(request).reset(key)
    return user, device_id


# ---------------------------------------------------------------- re-authentication


def _mark_reauth(conn: sqlite3.Connection, session: SessionInfo, settings: Settings) -> MeOut:
    now = int(time.time())
    conn.execute("UPDATE sessions SET reauth_at = ? WHERE id = ?", (now, session.session_id))
    conn.commit()
    return me_out(SessionInfo(session.session_id, session.user_id, session.username, session.role,
                              session.csrf_token, session.device_id, now, session.auth_method),
                  settings)


@router.post("/reauth", response_model=MeOut)
def reauth(
    body: ReauthIn,
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{session.username.casefold()}")
    _check_locked(request, conn, "auth.reauth", session.username, *keys)
    user = conn.execute(f"SELECT {USER_COLUMNS} FROM users WHERE id = ?",
                        (session.user_id,)).fetchone()
    ok = verify_password(user["password_hash"], body.password)
    if ok and user_has_totp(user):
        if not body.totp:
            raise HTTPException(401, "totp_required")
        ok = check_totp(conn, user, body.totp)
    if not ok:
        _limiter(request).record_failure(*keys)
        audit.record(conn, "auth.reauth", "fail", actor=session.user_id, ip=ip,
                     target=session.username)
        raise HTTPException(401, "That didn't match. Try again.")
    _limiter(request).reset(*keys)
    audit.record(conn, "auth.reauth", "ok", actor=session.user_id, ip=ip, detail="password")
    return _mark_reauth(conn, session, settings)


@router.post("/reauth/passkey/options", response_model=OptionsOut)
def reauth_passkey_options(
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> OptionsOut:
    rp_id, _ = relying_party(request)
    rows = conn.execute("SELECT p.credential_id FROM passkeys p JOIN devices d ON d.id = p.device_id"
                        " WHERE p.user_id = ? AND p.rp_id = ? AND d.revoked_at IS NULL",
                        (session.user_id, rp_id)).fetchall()
    if not rows:
        raise HTTPException(404, "No passkey for this address yet")
    opts = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[PublicKeyCredentialDescriptor(id=r["credential_id"]) for r in rows],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    handle = _challenges(request).put(
        "reauth", {"challenge": opts.challenge, "rp_id": rp_id, "session": session.session_id})
    return OptionsOut(handle=handle, options=options_json(opts))


@router.post("/reauth/passkey", response_model=MeOut)
def reauth_passkey(
    body: PasskeyIn,
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MeOut:
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"user:{session.username.casefold()}")
    _check_locked(request, conn, "auth.reauth", session.username, *keys)
    state = _challenges(request).take(body.handle, "reauth")
    try:
        if state is not None and state["session"] != session.session_id:
            raise ValueError("challenge belongs to another session")
        _verify_assertion(conn, request, state, body.credential, user_id=session.user_id)
    except ValueError as exc:
        _limiter(request).record_failure(*keys)
        audit.record(conn, "auth.reauth", "fail", actor=session.user_id, ip=ip, detail=str(exc))
        raise HTTPException(401, "Passkey not recognised") from None
    _limiter(request).reset(*keys)
    audit.record(conn, "auth.reauth", "ok", actor=session.user_id, ip=ip, detail="passkey")
    return _mark_reauth(conn, session, settings)


# ---------------------------------------------------------------- session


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
def me(session: SessionInfo = Depends(current_session),
       settings: Settings = Depends(get_settings)) -> MeOut:
    return me_out(session, settings)

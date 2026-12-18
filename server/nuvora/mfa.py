"""Second factors: TOTP verification against a user row, and WebAuthn relying-party helpers."""

from __future__ import annotations

import ipaddress
import json
import logging
import sqlite3
from typing import Any

from fastapi import HTTPException, Request

from nuvora import dpapi, totp

log = logging.getLogger(__name__)

RP_NAME = "Nuvora"
LOOPBACK_NAMES = {"localhost"}


def user_has_totp(user: sqlite3.Row) -> bool:
    return bool(user["totp_secret"])


def check_totp(conn: sqlite3.Connection, user: sqlite3.Row, code: str) -> bool:
    """Verify a TOTP code for `user` and burn its time step (no replay)."""
    try:
        secret = dpapi.unprotect(user["totp_secret"]).decode()
    except dpapi.SecretUnavailable:
        # Fail closed. Happens if the database moved to another Windows account;
        # fix with `nuvora user totp-off <name>` and enrol again.
        log.error("TOTP secret for %s cannot be decrypted by this Windows account", user["username"])
        return False
    step = totp.verify(secret, code, user["totp_last_step"])
    if step is None:
        return False
    # Conditional update: two concurrent requests can't both use the same code.
    cur = conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                       (step, user["id"], step))
    conn.commit()
    return cur.rowcount == 1


def relying_party(request: Request) -> tuple[str, list[str]]:
    """RP ID and acceptable origins for this request.

    Derived from the Host header, which TrustedHostMiddleware has already checked against
    the allow-list. Passkeys are bound to the hostname, so ones made on `localhost` only
    work there and ones made on the .ts.net name only work there.
    """
    host = request.headers.get("host", "")
    hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    hostname = hostname.strip("[]").lower()
    try:
        ipaddress.ip_address(hostname)
        raise HTTPException(400, "Passkeys need a hostname: open Nuvora via localhost or its "
                                 ".ts.net address, not an IP address")
    except ValueError:
        pass
    if not hostname:
        raise HTTPException(400, "Missing Host header")
    origins = [f"https://{host}"]
    if hostname in LOOPBACK_NAMES:
        origins.append(f"http://{host}")  # browsers treat http://localhost as secure
    return hostname, origins


def parse_credential(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not isinstance(raw.get("rawId"), str):
        raise HTTPException(400, "Malformed passkey response")
    return raw


def options_json(options: Any) -> dict[str, Any]:
    from webauthn import options_to_json
    return json.loads(options_to_json(options))

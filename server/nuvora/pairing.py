"""One-time device pairing codes (shown as a QR code on the laptop)."""

from __future__ import annotations

import sqlite3
import time
from urllib.parse import urlsplit

from nuvora import audit
from nuvora.security import hash_token, new_token

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def create_code(conn: sqlite3.Connection, user_id: int, device_name: str, minutes: int,
                *, ip: str | None = None) -> tuple[str, int]:
    """Create a code for `user_id`, replacing any unused one. Returns (token, expires_at)."""
    now = int(time.time())
    token = new_token()
    expires = now + minutes * 60
    conn.execute("DELETE FROM pairing_codes WHERE user_id = ? AND used_at IS NULL", (user_id,))
    conn.execute(
        "INSERT INTO pairing_codes (token_hash, user_id, device_name, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?)", (hash_token(token), user_id, device_name, now, expires))
    conn.commit()
    audit.record(conn, "pairing.created", "ok", actor=user_id, ip=ip, target=device_name)
    return token, expires


def pairing_url(base_url: str, token: str) -> str:
    # In the fragment, so the code never appears in request lines, proxy logs or Referer.
    return f"{base_url.rstrip('/')}/#pair={token}"


def is_reachable_from_phone(base_url: str) -> bool:
    return (urlsplit(base_url).hostname or "").lower() not in LOOPBACK_HOSTS

"""Security alerts: audit-log events a user should hear about.

Shared by the web banner (/api/alerts) and the desktop tray's notifications, so both
always agree on what counts as an alert and how it is worded.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

# Things about your own account that you'd want to know happened.
ACCOUNT_ACTIONS = ("device.paired", "passkey.added", "device.revoked", "totp.enabled",
                   "totp.disabled", "password.changed", "auth.new_ip", "pairing.created")


@dataclass
class AlertRow:
    id: int
    ts: float
    severity: str  # 'info' | 'warning'
    message: str


def message(r: sqlite3.Row) -> tuple[str, str]:
    a, t, ip = r["action"], r["target"] or "", r["ip"] or "unknown address"
    if r["outcome"] == "locked":
        return "warning", f"Sign-in temporarily locked after repeated failures (from {ip})"
    return {
        "device.paired": ("info", f"New device paired: {t}"),
        "pairing.created": ("info", f"Pairing code created for {t}"),
        "passkey.added": ("info", f"Passkey added: {t}"),
        "device.revoked": ("info", f"Device removed: {t}"),
        "totp.enabled": ("info", "Authenticator-app codes turned on"),
        "totp.disabled": ("warning", "Authenticator-app codes turned off"),
        "password.changed": ("info", "Password changed"),
        "auth.new_ip": ("info", f"Signed in from a new address ({ip})"),
        "auth.login": ("warning", f"Failed sign-in attempt for {t} from {ip}"),
        "passkey.clone_suspected": ("warning", "A passkey reported an unexpected counter. "
                                               "It may have been copied: remove that device."),
    }.get(a, ("info", a))


def fetch(conn: sqlite3.Connection, user_id: int, username: str, role: str,
          after_id: int = 0, limit: int = 50) -> list[AlertRow]:
    """Alerts for one user newer than `after_id`, newest first."""
    marks = ",".join("?" * len(ACCOUNT_ACTIONS))
    rows = conn.execute(
        f"""
        SELECT id, ts, action, outcome, target, ip FROM audit_log
        WHERE id > ? AND (
            (actor_user_id = ? AND outcome = 'ok' AND action IN ({marks}))
            OR (action = 'auth.login' AND outcome IN ('fail', 'locked') AND target = ? COLLATE NOCASE)
            OR (? AND outcome = 'locked')
            OR (actor_user_id = ? AND action = 'passkey.clone_suspected')
        )
        ORDER BY id DESC LIMIT ?
        """,
        (after_id, user_id, *ACCOUNT_ACTIONS, username, 1 if role == "owner" else 0, user_id,
         limit),
    ).fetchall()
    return [AlertRow(r["id"], r["ts"], *message(r)) for r in rows]


def latest_id(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit_log").fetchone()[0]

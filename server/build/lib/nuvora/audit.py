"""Append-only audit log (UPDATE/DELETE are blocked by SQLite triggers)."""

from __future__ import annotations

import sqlite3
import time


def record(
    conn: sqlite3.Connection,
    action: str,
    outcome: str,
    *,
    actor: int | None = None,
    ip: str | None = None,
    target: str | None = None,
    detail: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO audit_log (ts, actor_user_id, ip, action, target, outcome, detail)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            time.time(),
            actor,
            ip,
            action,
            target[:512] if target else None,
            outcome,
            detail[:1024] if detail else None,
        ),
    )
    conn.commit()

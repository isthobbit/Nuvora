"""Audit log viewer and security alerts."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from nuvora.deps import SessionInfo, current_session, get_db, recent_session

router = APIRouter(prefix="/api", tags=["activity"])

# Things about your own account that you'd want to know happened.
ACCOUNT_ACTIONS = ("device.paired", "passkey.added", "device.revoked", "totp.enabled",
                   "totp.disabled", "password.changed", "auth.new_ip", "pairing.created")


class AuditEntry(BaseModel):
    id: int
    ts: float
    username: str | None
    ip: str | None
    action: str
    outcome: str
    target: str | None
    detail: str | None


class AuditPage(BaseModel):
    entries: list[AuditEntry]
    next_before: int | None


class Alert(BaseModel):
    id: int
    ts: float
    severity: str  # 'info' | 'warning'
    message: str


class AlertsOut(BaseModel):
    alerts: list[Alert]


class AckIn(BaseModel):
    up_to: int = Field(ge=0)


def _entry(r: sqlite3.Row) -> AuditEntry:
    return AuditEntry(id=r["id"], ts=r["ts"], username=r["username"], ip=r["ip"],
                      action=r["action"], outcome=r["outcome"], target=r["target"],
                      detail=r["detail"])


@router.get("/audit", response_model=AuditPage)
def audit_log(
    before: int | None = Query(default=None, ge=1),
    limit: int = Query(default=100, ge=1, le=500),
    action: str | None = Query(default=None, max_length=40),
    session: SessionInfo = Depends(recent_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> AuditPage:
    """The owner sees everything; members see only entries about themselves."""
    where, args = ["1 = 1"], []
    if before is not None:
        where.append("a.id < ?")
        args.append(before)
    if action:
        where.append("a.action LIKE ? ESCAPE '\\'")
        args.append(action.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if session.role != "owner":
        where.append("(a.actor_user_id = ? OR (a.action IN ('auth.login', 'auth.reauth')"
                     " AND a.target = ? COLLATE NOCASE))")
        args += [session.user_id, session.username]
    rows = conn.execute(
        "SELECT a.id, a.ts, u.username, a.ip, a.action, a.outcome, a.target, a.detail"
        " FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id"
        f" WHERE {' AND '.join(where)} ORDER BY a.id DESC LIMIT ?", (*args, limit + 1)).fetchall()
    entries = [_entry(r) for r in rows[:limit]]
    return AuditPage(entries=entries, next_before=entries[-1].id if len(rows) > limit else None)


def _message(r: sqlite3.Row) -> tuple[str, str]:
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


@router.get("/alerts", response_model=AlertsOut)
def alerts(
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> AlertsOut:
    seen = conn.execute("SELECT alerts_seen_id FROM users WHERE id = ?",
                        (session.user_id,)).fetchone()[0]
    is_owner = 1 if session.role == "owner" else 0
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
        ORDER BY id DESC LIMIT 50
        """,
        (seen, session.user_id, *ACCOUNT_ACTIONS, session.username, is_owner, session.user_id),
    ).fetchall()
    out = []
    for r in rows:
        severity, message = _message(r)
        out.append(Alert(id=r["id"], ts=r["ts"], severity=severity, message=message))
    return AlertsOut(alerts=out)


@router.post("/alerts/ack", status_code=204)
def ack_alerts(
    body: AckIn,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Response:
    top = conn.execute("SELECT COALESCE(MAX(id), 0) FROM audit_log").fetchone()[0]
    conn.execute("UPDATE users SET alerts_seen_id = MAX(alerts_seen_id, ?) WHERE id = ?",
                 (min(body.up_to, top), session.user_id))
    conn.commit()
    return Response(status_code=204)

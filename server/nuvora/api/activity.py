"""Audit log viewer and security alerts."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from nuvora import alerts as alert_rules
from nuvora.deps import SessionInfo, current_session, get_db, recent_session

router = APIRouter(prefix="/api", tags=["activity"])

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


@router.get("/alerts", response_model=AlertsOut)
def alerts(
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> AlertsOut:
    seen = conn.execute("SELECT alerts_seen_id FROM users WHERE id = ?",
                        (session.user_id,)).fetchone()[0]
    rows = alert_rules.fetch(conn, session.user_id, session.username, session.role, seen)
    out = [Alert(id=r.id, ts=r.ts, severity=r.severity, message=r.message) for r in rows]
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

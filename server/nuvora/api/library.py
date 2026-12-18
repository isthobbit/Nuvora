"""Index-backed endpoints: search, recent files and the dashboard."""

from __future__ import annotations

import os
import shutil
import sqlite3
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from nuvora.api.files import Entry, file_entry
from nuvora.deps import SessionInfo, current_session, get_db

router = APIRouter(prefix="/api", tags=["library"])

KindFilter = Literal["image", "video", "audio", "document", "media"]


class Hit(Entry):
    root_id: int
    root_name: str
    path: str


class RootStats(BaseModel):
    id: int
    name: str
    files: int
    bytes: int
    images: int
    videos: int
    disk_total: int | None
    disk_free: int | None


class Dashboard(BaseModel):
    roots: list[RootStats]
    recent_media: list[Hit]
    recent_files: list[Hit]
    indexed_at: float | None


_HIT_SELECT = """
SELECT f.root_id, r.name AS root_name, f.rel_path, f.name, f.kind, f.size, f.mtime
FROM files f
JOIN roots r ON r.id = f.root_id
JOIN grants g ON g.root_id = f.root_id AND g.user_id = :user
"""


def _kind_clause(kind: KindFilter | None) -> str:
    if kind is None:
        return ""
    if kind == "media":
        return " AND f.kind IN ('image', 'video')"
    return " AND f.kind = :kind"


def _hits(rows: list[sqlite3.Row], video_thumbs: bool) -> list[Hit]:
    hits = []
    for r in rows:
        kind = "dir" if r["kind"] == "dir" else "file"
        e = file_entry(r["name"], kind, r["size"], r["mtime"], video_thumbs)
        hits.append(Hit(**e.model_dump(), root_id=r["root_id"], root_name=r["root_name"],
                        path=r["rel_path"]))
    return hits


def _recent(conn: sqlite3.Connection, user_id: int, kind: KindFilter | None, limit: int,
            exclude_media: bool = False) -> list[sqlite3.Row]:
    sql = _HIT_SELECT + " WHERE f.kind <> 'dir'" + _kind_clause(kind)
    if exclude_media:
        sql += " AND f.kind NOT IN ('image', 'video')"
    sql += " ORDER BY f.mtime DESC LIMIT :limit"
    return conn.execute(sql, {"user": user_id, "kind": kind, "limit": limit}).fetchall()


@router.get("/search", response_model=list[Hit])
def search(
    request: Request,
    q: str = Query(min_length=1, max_length=200),
    kind: KindFilter | None = None,
    limit: int = Query(100, ge=1, le=500),
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> list[Hit]:
    q = q.strip()
    params = {"user": session.user_id, "kind": kind, "limit": limit}
    if len(q) >= 3:
        # Quote as a single FTS5 phrase: user input can never become query syntax.
        params["q"] = '"' + q.replace('"', '""') + '"'
        sql = (_HIT_SELECT + " JOIN files_fts ON files_fts.rowid = f.id"
               " WHERE files_fts MATCH :q" + _kind_clause(kind) +
               " ORDER BY (f.kind = 'dir') DESC, rank LIMIT :limit")
    else:  # trigram needs 3+ characters; short queries fall back to LIKE
        params["q"] = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql = (_HIT_SELECT + " WHERE f.name LIKE :q ESCAPE '\\'" + _kind_clause(kind) +
               " ORDER BY (f.kind = 'dir') DESC, f.mtime DESC LIMIT :limit")
    rows = conn.execute(sql, params).fetchall()
    return _hits(rows, request.app.state.thumbnailer.video_supported)


@router.get("/recent", response_model=list[Hit])
def recent(
    request: Request,
    kind: KindFilter | None = None,
    limit: int = Query(30, ge=1, le=200),
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> list[Hit]:
    rows = _recent(conn, session.user_id, kind, limit)
    return _hits(rows, request.app.state.thumbnailer.video_supported)


@router.get("/dashboard", response_model=Dashboard)
def dashboard(
    request: Request,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Dashboard:
    video_thumbs = request.app.state.thumbnailer.video_supported
    rows = conn.execute(
        """
        SELECT r.id, r.name, r.path,
               COUNT(f.id) AS files, COALESCE(SUM(f.size), 0) AS bytes,
               COALESCE(SUM(f.kind = 'image'), 0) AS images,
               COALESCE(SUM(f.kind = 'video'), 0) AS videos
        FROM roots r
        JOIN grants g ON g.root_id = r.id AND g.user_id = ?
        LEFT JOIN files f ON f.root_id = r.id AND f.kind <> 'dir'
        GROUP BY r.id ORDER BY r.name
        """,
        (session.user_id,),
    ).fetchall()
    roots = []
    for r in rows:
        total = free = None
        if os.path.isdir(r["path"]):
            usage = shutil.disk_usage(r["path"])
            total, free = usage.total, usage.free
        roots.append(RootStats(id=r["id"], name=r["name"], files=r["files"], bytes=r["bytes"],
                               images=r["images"], videos=r["videos"],
                               disk_total=total, disk_free=free))
    return Dashboard(
        roots=roots,
        recent_media=_hits(_recent(conn, session.user_id, "media", 24), video_thumbs),
        recent_files=_hits(_recent(conn, session.user_id, None, 10, exclude_media=True),
                           video_thumbs),
        indexed_at=request.app.state.indexer.last_scan_at,
    )

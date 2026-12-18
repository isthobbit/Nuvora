"""Shared-folder listing and file download endpoints."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from nuvora import audit
from nuvora.deps import SessionInfo, client_ip, current_session, get_db
from nuvora.paths import (
    AccessPolicy,
    PathNotFound,
    PathRejected,
    entry_visible,
    full_lstat,
    resolve_in_root,
    split_relative,
)

router = APIRouter(prefix="/api/roots", tags=["files"])

MAX_ENTRIES = 5000

# Only these types are ever rendered by the browser; everything else downloads.
INLINE_TYPES: dict[str, str] = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif",
    ".webp": "image/webp", ".avif": "image/avif",
    ".mp4": "video/mp4", ".m4v": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime",
    ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".wav": "audio/wav", ".ogg": "audio/ogg",
}
FILE_CSP = "default-src 'none'; img-src 'self'; media-src 'self'; sandbox"


class RootOut(BaseModel):
    id: int
    name: str
    access: Literal["read", "readwrite"]


class Entry(BaseModel):
    name: str
    kind: Literal["dir", "file"]
    size: int | None
    modified: float


class Listing(BaseModel):
    root_id: int
    root_name: str
    path: str
    entries: list[Entry]
    truncated: bool


def _granted_root(conn: sqlite3.Connection, session: SessionInfo, root_id: int) -> sqlite3.Row:
    row = conn.execute(
        "SELECT r.id, r.name, r.path FROM roots r JOIN grants g ON g.root_id = r.id"
        " WHERE r.id = ? AND g.user_id = ?",
        (root_id, session.user_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Not found")
    return row


def _resolve(request: Request, conn: sqlite3.Connection, session: SessionInfo,
             root: sqlite3.Row, rel: str) -> Path:
    policy: AccessPolicy = request.app.state.policy
    try:
        return resolve_in_root(Path(root["path"]), rel, policy)
    except PathNotFound:
        raise HTTPException(404, "Not found") from None
    except PathRejected as exc:
        audit.record(conn, "path.denied", "denied", actor=session.user_id, ip=client_ip(request),
                     target=f"{root['name']}:{rel}", detail=str(exc))
        raise HTTPException(404, "Not found") from None


@router.get("", response_model=list[RootOut])
def list_roots(session: SessionInfo = Depends(current_session),
               conn: sqlite3.Connection = Depends(get_db)) -> list[RootOut]:
    rows = conn.execute(
        "SELECT r.id, r.name, g.access FROM roots r JOIN grants g ON g.root_id = r.id"
        " WHERE g.user_id = ? ORDER BY r.name",
        (session.user_id,),
    ).fetchall()
    return [RootOut(id=r["id"], name=r["name"], access=r["access"]) for r in rows]


@router.get("/{root_id}/entries", response_model=Listing)
def list_entries(
    root_id: int,
    request: Request,
    path: str = "",
    sort: Literal["name", "size", "modified"] = "name",
    order: Literal["asc", "desc"] = "asc",
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> Listing:
    root = _granted_root(conn, session, root_id)
    target = _resolve(request, conn, session, root, path)
    if not target.is_dir():
        raise HTTPException(400, "Not a folder")

    policy: AccessPolicy = request.app.state.policy
    entries: list[Entry] = []
    truncated = False
    with os.scandir(target) as it:
        for de in it:
            try:
                st = full_lstat(de.path, de.stat(follow_symlinks=False))
            except OSError:
                continue
            if not entry_visible(de.name, st, policy):
                continue
            is_dir, is_file = stat.S_ISDIR(st.st_mode), stat.S_ISREG(st.st_mode)
            if not (is_dir or is_file):
                continue
            if len(entries) >= MAX_ENTRIES:
                truncated = True
                break
            entries.append(Entry(name=de.name, kind="dir" if is_dir else "file",
                                 size=None if is_dir else st.st_size, modified=st.st_mtime))

    keys = {
        "name": lambda e: e.name.casefold(),
        "size": lambda e: e.size or 0,
        "modified": lambda e: e.modified,
    }
    entries.sort(key=keys[sort], reverse=order == "desc")
    entries.sort(key=lambda e: e.kind != "dir")  # stable: folders first

    return Listing(root_id=root["id"], root_name=root["name"],
                   path="/".join(split_relative(path)), entries=entries, truncated=truncated)


@router.get("/{root_id}/file")
def get_file(
    root_id: int,
    request: Request,
    path: str,
    inline: bool = False,
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> FileResponse:
    root = _granted_root(conn, session, root_id)
    target = _resolve(request, conn, session, root, path)
    if not target.is_file():
        raise HTTPException(404, "Not found")

    media_type = INLINE_TYPES.get(target.suffix.lower())
    disposition = "inline" if inline and media_type else "attachment"

    # Log once per view/download, not once per Range chunk while a video seeks.
    rng = request.headers.get("range", "").replace(" ", "")
    if not rng or rng.startswith("bytes=0-"):
        audit.record(conn, f"file.{'view' if disposition == 'inline' else 'download'}", "ok",
                     actor=session.user_id, ip=client_ip(request), target=f"{root['name']}:{path}")

    response = FileResponse(
        target,
        media_type=media_type or "application/octet-stream",
        filename=target.name,
        content_disposition_type=disposition,
    )
    response.headers["Content-Security-Policy"] = FILE_CSP
    return response

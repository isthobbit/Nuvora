"""Shared-folder listing, file download and thumbnail endpoints.

Root id 0 is the signed-in user's own upload inbox; it behaves like any other
shared folder for browsing, viewing and downloading.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from nuvora import audit
from nuvora.config import Settings
from nuvora.deps import SessionInfo, client_ip, current_session, get_db
from nuvora.media import INLINE_TYPES, Media, media_info
from nuvora.paths import (
    AccessPolicy,
    PathNotFound,
    PathRejected,
    entry_visible,
    full_lstat,
    resolve_in_root,
    split_relative,
)
from nuvora.thumbs import ThumbnailError, Thumbnailer
from nuvora.uploads import user_inbox

router = APIRouter(prefix="/api/roots", tags=["files"])

INBOX_ROOT_ID = 0
INBOX_NAME = "Uploads"
MAX_ENTRIES = 5000
FILE_CSP = "default-src 'none'; img-src 'self'; media-src 'self'; sandbox"
THUMB_CACHE = "private, max-age=604800"


class RootOut(BaseModel):
    id: int
    name: str
    access: Literal["read", "readwrite", "inbox"]


class Entry(BaseModel):
    name: str
    kind: Literal["dir", "file"]
    size: int | None
    modified: float
    media: Media | None = None
    thumb: bool = False
    inline: bool = False


class Listing(BaseModel):
    root_id: int
    root_name: str
    path: str
    entries: list[Entry]
    truncated: bool


@dataclass(frozen=True)
class RootRef:
    id: int
    name: str
    path: Path


def granted_root(request: Request, conn: sqlite3.Connection, session: SessionInfo,
                 root_id: int) -> RootRef:
    settings: Settings = request.app.state.settings
    if root_id == INBOX_ROOT_ID:
        if not settings.uploads_enabled:
            raise HTTPException(404, "Not found")
        return RootRef(INBOX_ROOT_ID, INBOX_NAME, user_inbox(settings.inbox_dir, session.username))
    row = conn.execute(
        "SELECT r.id, r.name, r.path FROM roots r JOIN grants g ON g.root_id = r.id"
        " WHERE r.id = ? AND g.user_id = ?",
        (root_id, session.user_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Not found")
    return RootRef(row["id"], row["name"], Path(row["path"]))


def resolve(request: Request, conn: sqlite3.Connection, session: SessionInfo,
            root: RootRef, rel: str) -> Path:
    policy: AccessPolicy = request.app.state.policy
    try:
        return resolve_in_root(root.path, rel, policy)
    except PathNotFound:
        raise HTTPException(404, "Not found") from None
    except PathRejected as exc:
        audit.record(conn, "path.denied", "denied", actor=session.user_id, ip=client_ip(request),
                     target=f"{root.name}:{rel}", detail=str(exc))
        raise HTTPException(404, "Not found") from None


def file_entry(name: str, kind: str, size: int | None, modified: float,
               video_thumbs: bool) -> Entry:
    if kind == "dir":
        return Entry(name=name, kind="dir", size=None, modified=modified)
    info = media_info(os.path.splitext(name)[1], video_thumbs)
    return Entry(name=name, kind="file", size=size, modified=modified,
                 media=info.media, thumb=info.thumb, inline=info.inline)


@router.get("", response_model=list[RootOut])
def list_roots(request: Request, session: SessionInfo = Depends(current_session),
               conn: sqlite3.Connection = Depends(get_db)) -> list[RootOut]:
    rows = conn.execute(
        "SELECT r.id, r.name, g.access FROM roots r JOIN grants g ON g.root_id = r.id"
        " WHERE g.user_id = ? ORDER BY r.name",
        (session.user_id,),
    ).fetchall()
    roots = [RootOut(id=r["id"], name=r["name"], access=r["access"]) for r in rows]
    if request.app.state.settings.uploads_enabled:
        roots.append(RootOut(id=INBOX_ROOT_ID, name=INBOX_NAME, access="inbox"))
    return roots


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
    root = granted_root(request, conn, session, root_id)
    target = resolve(request, conn, session, root, path)
    if not target.is_dir():
        raise HTTPException(400, "Not a folder")

    policy: AccessPolicy = request.app.state.policy
    video_thumbs = request.app.state.thumbnailer.video_supported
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
            entries.append(file_entry(de.name, "dir" if is_dir else "file",
                                      st.st_size, st.st_mtime, video_thumbs))

    keys = {
        "name": lambda e: e.name.casefold(),
        "size": lambda e: e.size or 0,
        "modified": lambda e: e.modified,
    }
    entries.sort(key=keys[sort], reverse=order == "desc")
    entries.sort(key=lambda e: e.kind != "dir")  # stable: folders first

    return Listing(root_id=root.id, root_name=root.name,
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
    root = granted_root(request, conn, session, root_id)
    target = resolve(request, conn, session, root, path)
    if not target.is_file():
        raise HTTPException(404, "Not found")

    media_type = INLINE_TYPES.get(target.suffix.lower())
    disposition = "inline" if inline and media_type else "attachment"

    # Log once per view/download, not once per Range chunk while a video seeks.
    rng = request.headers.get("range", "").replace(" ", "")
    if not rng or rng.startswith("bytes=0-"):
        audit.record(conn, f"file.{'view' if disposition == 'inline' else 'download'}", "ok",
                     actor=session.user_id, ip=client_ip(request), target=f"{root.name}:{path}")

    response = FileResponse(
        target,
        media_type=media_type or "application/octet-stream",
        filename=target.name,
        content_disposition_type=disposition,
    )
    response.headers["Content-Security-Policy"] = FILE_CSP
    return response


@router.get("/{root_id}/thumb")
def get_thumb(
    root_id: int,
    request: Request,
    path: str,
    size: Literal["thumb", "preview"] = "thumb",
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> FileResponse:
    root = granted_root(request, conn, session, root_id)
    target = resolve(request, conn, session, root, path)
    if not target.is_file():
        raise HTTPException(404, "Not found")
    thumbnailer: Thumbnailer = request.app.state.thumbnailer
    try:
        image = thumbnailer.get(target, os.stat(target), size)
    except ThumbnailError:
        raise HTTPException(404, "No preview available") from None
    return FileResponse(image, media_type="image/jpeg", headers={
        "Cache-Control": THUMB_CACHE,
        "Content-Security-Policy": FILE_CSP,
    })

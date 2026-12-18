"""Upload endpoint: phone → laptop, into the user's own inbox only.

The request body is the raw file (no multipart parsing), streamed to a temp file
with a hard size limit, then atomically moved into place without overwriting.
"""

from __future__ import annotations

import secrets
import shutil
import sqlite3
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from nuvora import audit
from nuvora.av import ScanResult, scan_file
from nuvora.config import Settings
from nuvora.deps import SessionInfo, client_ip, current_session, get_db
from nuvora.uploads import (
    UploadRejected,
    commit_upload,
    mark_of_the_web,
    partial_dir,
    safe_upload_name,
    user_inbox,
)

router = APIRouter(prefix="/api/uploads", tags=["uploads"])

MB = 1024 * 1024


class UploadOut(BaseModel):
    name: str
    size: int


@router.post("", response_model=UploadOut, status_code=201)
async def upload(
    request: Request,
    filename: str = Query(min_length=1, max_length=1024),
    session: SessionInfo = Depends(current_session),
    conn: sqlite3.Connection = Depends(get_db),
) -> UploadOut:
    settings: Settings = request.app.state.settings
    if not settings.uploads_enabled:
        raise HTTPException(403, "Uploads are turned off")
    ip = client_ip(request)

    try:
        name = safe_upload_name(filename, request.app.state.policy)
    except UploadRejected as exc:
        audit.record(conn, "file.upload", "denied", actor=session.user_id, ip=ip,
                     target=filename, detail=str(exc))
        raise HTTPException(400, str(exc)) from None

    max_bytes = settings.max_upload_mb * MB
    declared = request.headers.get("content-length", "")
    declared_size = int(declared) if declared.isdigit() else 0
    if declared_size > max_bytes:
        raise HTTPException(413, f"Files are limited to {settings.max_upload_mb} MB")

    inbox = user_inbox(settings.inbox_dir, session.username)
    free = shutil.disk_usage(inbox).free
    if free - declared_size < settings.upload_min_free_mb * MB:
        raise HTTPException(507, "Not enough free space on the laptop")

    tmp = partial_dir(inbox) / f"{secrets.token_hex(16)}.part"
    written = 0
    try:
        with open(tmp, "xb") as f:
            async for chunk in request.stream():
                written += len(chunk)
                if written > max_bytes:
                    raise HTTPException(413, f"Files are limited to {settings.max_upload_mb} MB")
                await run_in_threadpool(f.write, chunk)
        if written == 0:
            raise HTTPException(400, "Empty file")
        scan_note = await _scan(request, conn, session, tmp, name)
        final = await run_in_threadpool(commit_upload, tmp, inbox, name)
    except ClientDisconnect:
        raise HTTPException(400, "Upload interrupted") from None
    except UploadRejected as exc:
        raise HTTPException(409, str(exc)) from None
    finally:
        tmp.unlink(missing_ok=True)

    mark_of_the_web(final)
    audit.record(conn, "file.upload", "ok", actor=session.user_id, ip=ip,
                 target=f"Uploads:{final.name}", detail=f"{written} bytes{scan_note}")
    return UploadOut(name=final.name, size=written)


async def _scan(request: Request, conn: sqlite3.Connection, session: SessionInfo,
                tmp: Path, name: str) -> str:
    """Defender scan before the file is kept. Threat: 422. Scanner failure: kept, noted in audit."""
    settings: Settings = request.app.state.settings
    scanner = request.app.state.av_scanner
    if not settings.upload_av_scan or scanner is None:
        return ""
    result, info = await run_in_threadpool(scan_file, scanner, tmp, settings.av_scan_timeout_seconds)
    if result is ScanResult.THREAT:
        audit.record(conn, "file.upload", "denied", actor=session.user_id, ip=client_ip(request),
                     target=name, detail=f"malware: {info}")
        raise HTTPException(422, "Microsoft Defender flagged this file, so it was not saved")
    return "" if result is ScanResult.CLEAN else f"; scan {result.value}: {info[:200]}"

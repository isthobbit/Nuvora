"""Optional on-demand Microsoft Defender scan of uploads (on top of real-time protection)."""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
from enum import Enum
from pathlib import Path

log = logging.getLogger(__name__)

_THREATS = re.compile(r"found\s+(\d+)\s+threat", re.IGNORECASE)


class ScanResult(str, Enum):
    CLEAN = "clean"
    THREAT = "threat"
    ERROR = "error"  # scanner unavailable or failed: real-time protection still applies


def find_scanner() -> Path | None:
    if sys.platform != "win32":
        return None
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    candidate = program_files / "Windows Defender" / "MpCmdRun.exe"
    return candidate if candidate.is_file() else None


def scan_file(scanner: Path, path: Path, timeout: float) -> tuple[ScanResult, str]:
    # Exit code 2 means "threat found" *or* "scan failed", so the output is parsed too.
    try:
        proc = subprocess.run(
            [str(scanner), "-Scan", "-ScanType", "3", "-File", str(path.resolve()),
             "-DisableRemediation"],
            capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ScanResult.ERROR, str(exc)
    output = (proc.stdout or "") + (proc.stderr or "")
    match = _THREATS.search(output)
    if proc.returncode == 0 and "no threats" in output.lower():
        return ScanResult.CLEAN, ""
    if match and int(match.group(1)) > 0:
        return ScanResult.THREAT, output.strip()[-300:]
    return ScanResult.ERROR, f"exit {proc.returncode}: {output.strip()[-300:]}"

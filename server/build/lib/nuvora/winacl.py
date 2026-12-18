"""NTFS permissions for the low-privilege service account.

Operating-system containment: the account the server runs as can *read* the shared
folders and *modify* only the upload inbox, so even a bug in Nuvora's own path checks
cannot reach anything else on the laptop.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

READ = "(OI)(CI)RX"
MODIFY = "(OI)(CI)M"

# Well-known SIDs that mean "lots of people".
BROAD_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "Users",
    "S-1-5-7": "Anonymous",
}


def _run(cmd: list[str]) -> tuple[int, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def grant_command(path: Path, account: str, rights: str) -> list[str]:
    return ["icacls", str(path), "/grant", f"{account}:{rights}", "/Q"]


def remove_command(path: Path, account: str) -> list[str]:
    return ["icacls", str(path), "/remove:g", account, "/Q"]


def plan(account: str, roots: list[Path], inbox: Path | None) -> list[list[str]]:
    cmds = [grant_command(r, account, READ) for r in roots]
    if inbox is not None:
        cmds.append(grant_command(inbox, account, MODIFY))
    return cmds


def apply(cmds: list[list[str]]) -> list[tuple[list[str], int, str]]:
    if sys.platform != "win32":
        raise RuntimeError("NTFS permissions can only be changed on Windows")
    return [(cmd, *_run(cmd)) for cmd in cmds]


def broad_access(path: Path) -> list[str]:
    """Names of broad groups that have an allow entry on `path` (via PowerShell Get-Acl)."""
    if sys.platform != "win32":
        return []
    script = (
        "(Get-Acl -LiteralPath $args[0]).Access | Where-Object AccessControlType -eq 'Allow' |"
        " ForEach-Object { try { $_.IdentityReference.Translate("
        "[System.Security.Principal.SecurityIdentifier]).Value } catch {} }"
    )
    code, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script, str(path)])
    if code != 0:
        return []
    sids = {line.strip() for line in out.splitlines()}
    return sorted(name for sid, name in BROAD_SIDS.items() if sid in sids)


def has_grant(path: Path, account: str) -> bool:
    code, out = _run(["icacls", str(path)])
    short = account.split("\\")[-1].lower()
    return code == 0 and any(short in line.lower() for line in out.splitlines())

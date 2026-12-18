"""Upload safety: file naming, per-user inboxes, atomic no-overwrite commit, Mark-of-the-Web.

See docs/DESIGN.md §5.6.
"""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path

from nuvora.paths import (
    IS_WINDOWS,
    AccessPolicy,
    PathRejected,
    is_redirect,
    validate_component,
)

PARTIAL_DIR = ".nuvora-partial"
MAX_STEM = 120

# Executable or auto-running types. Uploads are never executed by Nuvora, but these
# are refused so a stolen session cannot plant something you might double-click later.
BLOCKED_EXTENSIONS = frozenset({
    ".exe", ".dll", ".com", ".bat", ".cmd", ".scr", ".pif", ".cpl", ".msi", ".msp", ".mst",
    ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".wsc", ".hta",
    ".lnk", ".url", ".scf", ".reg", ".inf", ".jar", ".application", ".appref-ms", ".gadget",
    ".msc", ".settingcontent-ms", ".library-ms", ".search-ms", ".iso", ".img", ".vhd",
    ".vhdx", ".xll", ".appx", ".msix", ".appxbundle", ".msixbundle", ".chm", ".sys", ".drv",
    ".ocx",
})

_UNSAFE_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


class UploadRejected(Exception):
    """Message is safe to show to the client."""


def safe_upload_name(raw: str, policy: AccessPolicy) -> str:
    """Turn a client-supplied filename into a safe single path component."""
    name = unicodedata.normalize("NFC", raw)
    name = re.split(r"[\\/]", name)[-1]            # drop any directory part
    name = _UNSAFE_CHARS.sub("_", name).strip().rstrip(". ")
    stem, ext = os.path.splitext(name)
    if ext.lower() in BLOCKED_EXTENSIONS:
        raise UploadRejected(f"{ext} files can't be uploaded")
    if len(ext) > 16:
        raise UploadRejected("file extension too long")
    stem = stem[:MAX_STEM].rstrip(". ") or "upload"
    if stem.startswith("."):
        stem = "upload" + stem
    name = stem + ext
    try:
        validate_component(name)
    except PathRejected:                           # e.g. CON.jpg, PROGRA~1.txt
        name = "upload" + ext
        validate_component(name)
    if policy.is_denied_name(name):
        raise UploadRejected("that kind of file can't be uploaded")
    return name


def validate_inbox_base(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if is_redirect(os.lstat(path)):
        raise PathRejected(f"inbox {path} is a link or junction")


def user_inbox(base: Path, username: str) -> Path:
    validate_component(username)
    inbox = base / username
    inbox.mkdir(parents=True, exist_ok=True)
    if is_redirect(os.lstat(inbox)):
        raise PathRejected(f"inbox {inbox} is a link or junction")
    return inbox


def partial_dir(inbox: Path) -> Path:
    d = inbox / PARTIAL_DIR
    d.mkdir(exist_ok=True)
    return d


def commit_upload(tmp: Path, inbox: Path, name: str) -> Path:
    """Move `tmp` into `inbox` under `name`, adding ' (n)' rather than overwriting."""
    stem, ext = os.path.splitext(name)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    for i in range(1000):
        candidate = inbox / (name if i == 0 else f"{stem} ({i}){ext}")
        try:
            fd = os.open(candidate, flags)  # atomically reserve the name
        except FileExistsError:
            continue
        os.close(fd)
        os.replace(tmp, candidate)          # replaces only our own empty placeholder
        return candidate
    raise UploadRejected("too many files with that name")


def mark_of_the_web(path: Path) -> None:
    """Tag the file as internet-sourced so Windows SmartScreen/Office treat it with care."""
    if not IS_WINDOWS:
        return
    try:
        with open(f"{path}:Zone.Identifier", "w", encoding="ascii", newline="") as f:
            f.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError:
        pass  # not NTFS (e.g. exFAT USB drive)

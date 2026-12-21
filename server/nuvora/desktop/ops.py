"""What the tray app does, without any UI: easy to test and to reuse."""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from nuvora import admin, alerts, db, pairing
from nuvora.config import Settings
from nuvora.paths import default_protected_paths
from nuvora.security import hash_token


class DeskError(Exception):
    pass


@dataclass
class Owner:
    id: int
    username: str
    role: str


@dataclass
class Folder:
    name: str
    path: str
    exists: bool


@dataclass
class Device:
    id: int
    name: str
    passkeys: int
    created_at: int
    last_seen_at: int | None


@dataclass
class Pairing:
    url: str
    token_hash: str
    expires_at: int


def connect(settings: Settings) -> sqlite3.Connection:
    """Open the server's database. The tray never creates or migrates it."""
    if not settings.db_path.is_file():
        raise DeskError(f"No Nuvora database at {settings.db_path}. Is Nuvora installed?")
    try:
        return db.connect(settings.db_path)
    except sqlite3.Error as exc:
        raise DeskError(f"Can't open the Nuvora database: {exc}") from exc


def owner(conn: sqlite3.Connection) -> Owner:
    row = conn.execute("SELECT id, username, role FROM users WHERE role = 'owner'"
                       " AND disabled = 0 ORDER BY id LIMIT 1").fetchone()
    if row is None:
        raise DeskError("No owner account yet. Create one with: nuvora user add <name> --role owner")
    return Owner(row["id"], row["username"], row["role"])


# ---- shared folders ------------------------------------------------------------------

_NAME_BAD = re.compile(r"[^\w .()-]+")


def suggest_name(conn: sqlite3.Connection, path: Path) -> str:
    """A valid, unused share name based on the folder's own name."""
    raw = path.name or path.drive.rstrip(":\\") or "Folder"
    base = " ".join(_NAME_BAD.sub(" ", raw).split())[:60]
    base = base or "Folder"
    taken = {r["name"].lower() for r in admin.list_roots(conn)}
    name, n = base, 2
    while name.lower() in taken:
        name, n = f"{base} ({n})", n + 1
    return name


def folders(conn: sqlite3.Connection) -> list[Folder]:
    return [Folder(r["name"], r["path"], Path(r["path"]).is_dir()) for r in admin.list_roots(conn)]


def share_folder(settings: Settings, conn: sqlite3.Connection, path: Path,
                 name: str | None = None) -> tuple[str, list[str]]:
    """Share `path` with the owner (read-only). Returns (name, warnings)."""
    who = owner(conn)
    name = name or suggest_name(conn, path)
    admin.add_root(conn, name, path, default_protected_paths(settings.data_dir))
    admin.grant(conn, who.username, name, "read")
    warnings = []
    if settings.service_account:
        real = conn.execute("SELECT path FROM roots WHERE name = ?", (name,)).fetchone()["path"]
        warnings += _acl(settings, [_winacl().grant_command(Path(real), settings.service_account,
                                                            _winacl().READ)])
    return name, warnings


def unshare_folder(settings: Settings, conn: sqlite3.Connection, name: str) -> list[str]:
    row = conn.execute("SELECT path FROM roots WHERE name = ?", (name,)).fetchone()
    admin.remove_root(conn, name)
    if settings.service_account and row and Path(row["path"]).exists():
        return _acl(settings, [_winacl().remove_command(Path(row["path"]),
                                                        settings.service_account)])
    return []


def _winacl():
    from nuvora import winacl

    return winacl


def _acl(settings: Settings, cmds: list[list[str]]) -> list[str]:
    try:
        results = _winacl().apply(cmds)
    except RuntimeError as exc:
        return [str(exc)]
    return [f"Couldn't change permissions on {cmd[1]}: {out or code}"
            for cmd, code, out in results if code != 0]


# ---- devices and pairing -------------------------------------------------------------

def devices(conn: sqlite3.Connection) -> list[Device]:
    who = owner(conn)
    return [Device(r["id"], r["name"], r["passkeys"], r["created_at"], r["last_seen_at"])
            for r in admin.list_devices(conn, who.username)]


def remove_device(conn: sqlite3.Connection, device_id: int) -> None:
    admin.revoke_device(conn, device_id)


def start_pairing(settings: Settings, conn: sqlite3.Connection, device_name: str) -> Pairing:
    base = settings.public_url
    if not base or not pairing.is_reachable_from_phone(base):
        raise DeskError("Nuvora has no address a phone can reach yet. Set NUVORA_PUBLIC_URL "
                        "to your Tailscale address in the data folder's nuvora.env.")
    name = device_name.strip()[:64] or "Phone"
    who = owner(conn)
    token, expires = pairing.create_code(conn, who.id, name, settings.pairing_minutes,
                                         ip="local")
    return Pairing(pairing.pairing_url(base, token), hash_token(token), expires)


def pairing_state(conn: sqlite3.Connection, p: Pairing) -> str:
    """'waiting', 'used' or 'expired'."""
    row = conn.execute("SELECT used_at, expires_at FROM pairing_codes WHERE token_hash = ?",
                       (p.token_hash,)).fetchone()
    if row is None:
        return "expired"  # replaced by a newer code
    if row["used_at"]:
        return "used"
    return "expired" if row["expires_at"] <= time.time() else "waiting"


def cancel_pairing(conn: sqlite3.Connection, p: Pairing) -> None:
    """Invalidate a code that was shown but not used (the window was closed)."""
    conn.execute("DELETE FROM pairing_codes WHERE token_hash = ? AND used_at IS NULL",
                 (p.token_hash,))
    conn.commit()


# ---- alerts --------------------------------------------------------------------------

def new_alerts(conn: sqlite3.Connection, after_id: int) -> tuple[list[alerts.AlertRow], int]:
    """Alerts newer than `after_id` (oldest first) and the id to remember next time."""
    who = owner(conn)
    rows = alerts.fetch(conn, who.id, who.username, who.role, after_id)
    top = max([after_id, *(r.id for r in rows)])
    return list(reversed(rows)), top


def recent_alerts(conn: sqlite3.Connection, limit: int = 30) -> list[alerts.AlertRow]:
    who = owner(conn)
    return alerts.fetch(conn, who.id, who.username, who.role, 0, limit)


# ---- health --------------------------------------------------------------------------

def server_running(settings: Settings, timeout: float = 3) -> bool:
    host = "127.0.0.1" if settings.host in ("0.0.0.0", "localhost") else settings.host
    req = urllib.request.Request(f"http://{host}:{settings.port}/api/health")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed local URL)
            return resp.status == 200
    except (urllib.error.URLError, OSError):
        return False


class ServerWatch:
    """Turns raw health checks into a steady status, so one slow reply isn't an outage.

    The server counts as down only after FAILURES failed checks in a row. A long gap
    between checks means the laptop slept; failures in the first WAKE_GRACE seconds
    after that are ignored, because everything is slow right after waking.
    """

    FAILURES = 4  # about 40 seconds at the tray's 10-second interval
    SLEEP_GAP = 45.0  # longer than the slowest normal round of checks
    WAKE_GRACE = 60.0

    def __init__(self) -> None:
        self._last: float | None = None
        self.reset()

    def reset(self) -> None:
        """Forget the status, e.g. after a deliberate restart."""
        self.ok: bool | None = None
        self._failures = 0
        self._warned = False
        self._grace_until = 0.0

    def update(self, ok: bool, now: float) -> str | None:
        """Record a check made at wall-clock time `now`. Returns 'down' or 'up' when
        the user should be told, else None."""
        if self._last is not None and now - self._last > self.SLEEP_GAP:
            self._failures = 0
            self._grace_until = now + self.WAKE_GRACE
        self._last = now

        if ok:
            self.ok, self._failures = True, 0
            warned, self._warned = self._warned, False
            return "up" if warned else None

        if now < self._grace_until:
            return None
        self._failures += 1
        if self._failures < self.FAILURES:
            return None
        was, self.ok = self.ok, False
        if was is True:
            self._warned = True
            return "down"
        return None


def tailscale_state() -> str:
    """'connected', 'disconnected' or 'missing'."""
    exe = shutil.which("tailscale") or r"C:\Program Files\Tailscale\tailscale.exe"
    if not Path(exe).is_file():
        return "missing"
    try:
        proc = subprocess.run([exe, "status", "--json"], capture_output=True, text=True,
                              timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return "disconnected"
    online = data.get("BackendState") == "Running" and (data.get("Self") or {}).get("Online")
    return "connected" if online else "disconnected"

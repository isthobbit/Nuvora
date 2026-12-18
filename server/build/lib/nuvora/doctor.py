"""`nuvora doctor`: check this installation against the security checklist (DESIGN.md §5)."""

from __future__ import annotations

import ctypes
import json
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from nuvora import winacl
from nuvora.av import find_scanner
from nuvora.config import Settings, is_safe_bind

OK, INFO, WARN, FAIL = "ok", "info", "warn", "FAIL"

_BITLOCKER = {1: "on", 2: "off", 3: "encrypting", 4: "decrypting", 5: "suspended",
              6: "on (locked)", 8: "waiting for activation"}


@dataclass
class Check:
    status: str
    title: str
    detail: str = ""


def _run(cmd: list[str], timeout: float = 15) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, str(exc)
    return proc.returncode, proc.stdout.strip()


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _tailscale() -> str | None:
    found = shutil.which("tailscale")
    default = Path(r"C:\Program Files\Tailscale\tailscale.exe")
    return found or (str(default) if default.is_file() else None)


def check_network(s: Settings) -> list[Check]:
    out = [Check(OK, f"Listens only on {s.host}") if is_safe_bind(s.host) else
           Check(FAIL, f"Listens on {s.host}", "Use 127.0.0.1 behind `tailscale serve`.")]
    out.append(Check(OK, "Secure cookies") if s.cookie_secure else
               Check(WARN, "NUVORA_COOKIE_SECURE=false", "Only for local development over http."))
    ts_hosts = [h for h in s.allowed_hosts if h.lower().endswith(".ts.net")]
    out.append(Check(OK, f"Tailscale name allowed: {', '.join(ts_hosts)}") if ts_hosts else
               Check(INFO, "No .ts.net name in NUVORA_ALLOWED_HOSTS",
                     "Needed before phones can connect over Tailscale."))
    if s.public_url:
        host = urlsplit(s.public_url).hostname or ""
        good = s.public_url.startswith("https://") and host in [h.lower() for h in s.allowed_hosts]
        out.append(Check(OK, f"Public URL {s.public_url}") if good else
                   Check(WARN, f"Public URL {s.public_url}",
                         "Should be https:// and its host must be in NUVORA_ALLOWED_HOSTS."))
    else:
        out.append(Check(INFO, "NUVORA_PUBLIC_URL not set",
                         "Pairing QR codes will use whatever address you opened Nuvora with."))

    ts = _tailscale()
    if ts is None:
        out.append(Check(INFO, "Tailscale not found"))
    else:
        code, raw = _run([ts, "serve", "status", "--json"])
        try:
            status = json.loads(raw or "{}") if code == 0 else None
        except ValueError:
            status = None
        if status is None:
            out.append(Check(INFO, "Could not read `tailscale serve status`"))
        elif any(status.get("AllowFunnel", {}).values()):
            out.append(Check(FAIL, "Tailscale Funnel is ON",
                             "Funnel puts Nuvora on the public internet. Run: tailscale funnel reset"))
        elif not status:
            out.append(Check(INFO, "`tailscale serve` is not set up yet",
                             f"tailscale serve --bg --https=443 http://127.0.0.1:{s.port}"))
        else:
            out.append(Check(OK, "Tailscale serve configured, Funnel off"))
    return out


def check_accounts(conn: sqlite3.Connection) -> list[Check]:
    users = conn.execute(
        "SELECT u.username, u.role, u.totp_secret IS NOT NULL AS totp,"
        " (SELECT COUNT(*) FROM passkeys p JOIN devices d ON d.id = p.device_id"
        "  WHERE p.user_id = u.id AND d.revoked_at IS NULL) AS passkeys"
        " FROM users u WHERE u.disabled = 0").fetchall()
    if not any(u["role"] == "owner" for u in users):
        return [Check(WARN, "No owner account", "nuvora user add <name> --role owner")]
    out = []
    for u in users:
        if u["passkeys"] and u["totp"]:
            out.append(Check(OK, f"{u['username']}: passkey and authenticator codes"))
        elif u["passkeys"] or u["totp"]:
            what = "passkey" if u["passkeys"] else "authenticator codes"
            tip = "" if u["totp"] else "Turn on authenticator codes so password sign-in needs a second factor."
            out.append(Check(OK if u["totp"] else INFO, f"{u['username']}: {what}", tip))
        else:
            out.append(Check(WARN, f"{u['username']}: password only",
                             "Add a passkey or authenticator codes (Security page)."))
    return out


def check_host(s: Settings, roots: list[Path]) -> list[Check]:
    out = []
    if _is_admin():
        out.append(Check(WARN, "Running as an administrator",
                         "Run the server as the low-privilege service account instead."))
    if s.service_account:
        missing = [str(r) for r in roots + [s.inbox_dir] if r.exists()
                   and not winacl.has_grant(r, s.service_account)]
        out.append(Check(OK, f"Service account {s.service_account} has folder permissions")
                   if not missing else
                   Check(WARN, f"{s.service_account} lacks permissions on some folders",
                         "Run: nuvora service acl\n" + "\n".join(missing)))
    else:
        out.append(Check(INFO, "Not installed as a service",
                         "deploy/windows/Install-NuvoraService.ps1 adds OS-level containment."))

    broad = winacl.broad_access(s.data_dir) if s.data_dir.exists() else []
    out.append(Check(OK, "Data folder is private") if not broad else
               Check(WARN, f"Data folder readable by {', '.join(broad)}", str(s.data_dir)))

    if sys.platform == "win32":
        drive = s.data_dir.drive or "C:"
        code, raw = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          f"(New-Object -ComObject Shell.Application).NameSpace('{drive}')"
                          ".Self.ExtendedProperty('System.Volume.BitLockerProtection')"])
        state = _BITLOCKER.get(int(raw)) if code == 0 and raw.isdigit() else None
        if state in ("on", "on (locked)", "encrypting"):
            out.append(Check(OK, f"BitLocker {state} on {drive}"))
        else:
            out.append(Check(WARN, f"BitLocker {state or 'unknown'} on {drive}",
                             "A stolen laptop exposes everything. Turn on BitLocker / Device "
                             "encryption in Settings > Privacy & security."))

    out.append(Check(OK, "Microsoft Defender upload scan available") if find_scanner() and
               s.upload_av_scan else Check(INFO, "No on-demand upload scan",
                                           "Real-time antivirus still applies."))
    return out


def run(s: Settings, conn: sqlite3.Connection) -> list[Check]:
    roots = [Path(r["path"]) for r in conn.execute("SELECT path FROM roots")]
    return check_network(s) + check_accounts(conn) + check_host(s, roots)

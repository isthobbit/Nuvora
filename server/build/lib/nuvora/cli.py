"""Local administration CLI: `nuvora <command>`.

Admin actions are deliberately local-only: they require a shell on the laptop.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from datetime import datetime
from pathlib import Path

from nuvora import admin, db
from nuvora.config import Settings, is_safe_bind, load_settings
from nuvora.paths import PathRejected, default_protected_paths


def _prompt_password() -> str:
    first = getpass.getpass("Password (min 12 characters): ")
    if first != getpass.getpass("Repeat password: "):
        raise admin.AdminError("passwords do not match")
    return first


def _cmd_init(settings: Settings, _: argparse.Namespace) -> int:
    db.init_db(settings.db_path)
    print(f"Database ready at {settings.db_path}")
    return 0


def _cmd_user_add(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.create_user(conn, args.username, _prompt_password(), args.role)
    print(f"Created {args.role} {args.username!r}")
    return 0


def _cmd_user_passwd(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.set_password(conn, args.username, _prompt_password())
    print("Password changed; existing sessions were signed out.")
    return 0


def _service_acl(settings: Settings, cmds: list[list[str]]) -> None:
    """Apply NTFS changes for the service account, reporting (not failing) on errors."""
    from nuvora import winacl

    for cmd, code, out in winacl.apply(cmds):
        if code != 0:
            print(f"Warning: {' '.join(cmd)} failed: {out}", file=sys.stderr)


def _cmd_root_add(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        rid = admin.add_root(conn, args.name, Path(args.path),
                             default_protected_paths(settings.data_dir))
        path = Path(conn.execute("SELECT path FROM roots WHERE id = ?", (rid,)).fetchone()[0])
    print(f"Shared folder {args.name!r} added. Grant access with: nuvora grant <user> {args.name!r}")
    if settings.service_account:
        from nuvora import winacl

        _service_acl(settings, [winacl.grant_command(path, settings.service_account, winacl.READ)])
        print(f"Gave {settings.service_account} read-only access to {path}.")
    print("It will appear in search after the next index scan (or run: nuvora index).")
    return 0


def _cmd_root_remove(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        row = conn.execute("SELECT path FROM roots WHERE name = ?", (args.name,)).fetchone()
        admin.remove_root(conn, args.name)
    print(f"Shared folder {args.name!r} removed.")
    if settings.service_account and row and Path(row[0]).exists():
        from nuvora import winacl

        _service_acl(settings, [winacl.remove_command(Path(row[0]), settings.service_account)])
        print(f"Removed {settings.service_account}'s access to {row[0]}.")
    return 0


def _cmd_root_list(settings: Settings, _: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        rows = admin.list_roots(conn)
    for r in rows:
        print(f"{r['id']:>3}  {r['name']:<24} {r['path']}")
    if not rows:
        print("No shared folders yet. Add one with: nuvora root add <name> <path>")
    return 0


def _cmd_grant(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.grant(conn, args.username, args.root, args.access)
    print(f"{args.username} now has {args.access} access to {args.root!r}")
    return 0


def _cmd_revoke(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        n = admin.revoke_sessions(conn, args.username)
    print(f"Revoked {n} session(s).")
    return 0


def _cmd_audit(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        rows = conn.execute(
            "SELECT a.ts, u.username, a.ip, a.action, a.outcome, a.target FROM audit_log a"
            " LEFT JOIN users u ON u.id = a.actor_user_id ORDER BY a.id DESC LIMIT ?",
            (args.n,),
        ).fetchall()
    for r in reversed(rows):
        ts = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{ts}  {r['outcome']:<7} {r['action']:<20} {r['username'] or '-':<12} "
              f"{r['ip'] or '-':<15} {r['target'] or ''}")
    return 0


def _cmd_user_totp_off(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.totp_off(conn, args.username)
    print(f"Authenticator-app codes turned off for {args.username}.")
    return 0


def _cmd_pair(settings: Settings, args: argparse.Namespace) -> int:
    from nuvora import pairing, qr

    base = args.url or settings.public_url
    if not base:
        print("Set NUVORA_PUBLIC_URL (e.g. https://laptop.tailnet.ts.net) or pass --url.",
              file=sys.stderr)
        return 2
    with _conn(settings) as conn:
        uid = admin.user_id(conn, args.username)
        token, expires = pairing.create_code(conn, uid, args.name, settings.pairing_minutes,
                                             ip="local")
    url = pairing.pairing_url(base, token)
    print(qr.terminal(url))
    print(f"Scan with the phone's camera, or open:\n  {url}")
    print(f"Valid once, until {datetime.fromtimestamp(expires):%H:%M}. Anyone with this code can "
          f"sign in as {args.username} until then, so don't share it.")
    return 0


def _cmd_devices_list(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        rows = admin.list_devices(conn, args.username)
    for r in rows:
        seen = datetime.fromtimestamp(r["last_seen_at"]).strftime("%Y-%m-%d %H:%M") \
            if r["last_seen_at"] else "never"
        print(f"{r['id']:>4}  {r['name']:<28} passkeys: {r['passkeys']}  last seen: {seen}")
    if not rows:
        print("No devices.")
    return 0


def _cmd_devices_revoke(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.revoke_device(conn, args.id)
    print(f"Device {args.id} removed: its passkeys were deleted and it was signed out.")
    return 0


def _cmd_service_acl(settings: Settings, args: argparse.Namespace) -> int:
    from nuvora import winacl

    account = args.account or settings.service_account
    if not account:
        print("No service account: pass --account or set NUVORA_SERVICE_ACCOUNT.", file=sys.stderr)
        return 2
    with _conn(settings) as conn:
        roots = [Path(r["path"]) for r in admin.list_roots(conn)]
    inbox = settings.inbox_dir if settings.uploads_enabled else None
    if inbox is not None and not args.dry_run and not args.remove:
        inbox.mkdir(parents=True, exist_ok=True)
    if args.remove:
        cmds = [winacl.remove_command(p, account) for p in roots + ([inbox] if inbox else [])
                if p.exists()]
    else:
        cmds = winacl.plan(account, roots, inbox)
    for cmd in cmds:
        print(" ".join(f'"{c}"' if " " in c else c for c in cmd))
    if not args.dry_run:
        _service_acl(settings, cmds)
        if args.remove:
            print(f"Done: removed {account}'s access to {len(cmds)} folder(s).")
        else:
            print(f"Done: {account} can read {len(roots)} shared folder(s)"
                  + (" and write to the upload inbox." if inbox else "."))
    return 0


def _cmd_doctor(settings: Settings, _: argparse.Namespace) -> int:
    from nuvora import doctor

    with _conn(settings) as conn:
        checks = doctor.run(settings, conn)
    width = max(len(c.status) for c in checks)
    for c in checks:
        print(f"[{c.status:^{width}}] {c.title}")
        for line in c.detail.splitlines():
            print(f"  {'':{width}} {line}")
    failed = sum(c.status == doctor.FAIL for c in checks)
    warned = sum(c.status == doctor.WARN for c in checks)
    print(f"\n{failed} problem(s), {warned} warning(s).")
    return 1 if failed else 0


def _cmd_index(settings: Settings, _: argparse.Namespace) -> int:
    from nuvora.indexer import Indexer
    from nuvora.paths import AccessPolicy

    db.init_db(settings.db_path)
    policy = AccessPolicy(tuple(settings.denied_names), settings.show_dotfiles)
    n = Indexer(settings.db_path, policy, 0).scan_all()
    print(f"Indexed {n} files and folders.")
    return 0


def _cmd_serve(settings: Settings, _: argparse.Namespace) -> int:
    import logging
    import logging.config

    if settings.log_file:
        # Configure the file log first, so startup failures are recorded too
        # (a background task has no console to print them to).
        logging.config.dictConfig(_file_log_config(settings.log_file))
    log = logging.getLogger("nuvora")

    def fail(message: str) -> int:
        print(message, file=sys.stderr)
        log.error(message)
        return 2

    log.info("Starting as Windows user %s, data folder %s", getpass.getuser(), settings.data_dir)
    if not is_safe_bind(settings.host) and not settings.allow_unsafe_bind:
        return fail(f"Refusing to listen on {settings.host!r}: only loopback or Tailscale addresses "
                    "are allowed. Use `tailscale serve` in front of 127.0.0.1 (see README).")
    import uvicorn

    from nuvora.main import create_app

    try:
        app = create_app(settings)
        with _conn(settings) as conn:
            no_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    except PathRejected as exc:
        return fail(f"Upload inbox {settings.inbox_dir} is not allowed: {exc}. "
                    "Set NUVORA_INBOX_DIR to another folder.")
    except Exception:
        log.exception("Nuvora failed to start")
        raise
    if no_users:
        print("Warning: no users yet. Create one with: nuvora user add <name> --role owner",
              file=sys.stderr)
    if not settings.cookie_secure:
        print("Warning: NUVORA_COOKIE_SECURE=false. Use only for local development.", file=sys.stderr)
    extra = {}
    if settings.log_file:
        # The audit log already records file access, so the access log (full URLs,
        # including file paths) is left off.
        extra = {"log_config": _file_log_config(settings.log_file), "access_log": False}
    uvicorn.run(app, host=settings.host, port=settings.port, server_header=False,
                proxy_headers=True, forwarded_allow_ips="127.0.0.1", **extra)
    return 0


def _file_log_config(path: Path) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = {"class": "logging.handlers.RotatingFileHandler", "filename": str(path),
               "maxBytes": 5 * 1024 * 1024, "backupCount": 3, "encoding": "utf-8",
               "formatter": "plain"}
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
        "handlers": {"file": handler},
        "root": {"handlers": ["file"], "level": "INFO"},
        "loggers": {"uvicorn": {"level": "INFO"}, "uvicorn.access": {"level": "WARNING"}},
    }


class _conn:
    def __init__(self, settings: Settings) -> None:
        db.init_db(settings.db_path)
        self.conn = db.connect(settings.db_path)

    def __enter__(self):
        return self.conn

    def __exit__(self, *exc) -> None:
        self.conn.close()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nuvora", description="Nuvora local administration")
    p.add_argument("--data-dir", type=Path, help="data folder (default: %%LOCALAPPDATA%%\\Nuvora "
                   "or NUVORA_DATA_DIR)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database").set_defaults(func=_cmd_init)
    sub.add_parser("serve", help="run the server").set_defaults(func=_cmd_serve)
    sub.add_parser("index", help="rescan shared folders for search now").set_defaults(func=_cmd_index)

    user = sub.add_parser("user", help="manage users").add_subparsers(dest="sub", required=True)
    ua = user.add_parser("add", help="create a user")
    ua.add_argument("username")
    ua.add_argument("--role", choices=["owner", "member"], default="member")
    ua.set_defaults(func=_cmd_user_add)
    up = user.add_parser("passwd", help="change a password")
    up.add_argument("username")
    up.set_defaults(func=_cmd_user_passwd)
    ut = user.add_parser("totp-off", help="turn off authenticator-app codes (lost phone)")
    ut.add_argument("username")
    ut.set_defaults(func=_cmd_user_totp_off)

    root = sub.add_parser("root", help="manage shared folders").add_subparsers(dest="sub", required=True)
    ra = root.add_parser("add", help="share a folder")
    ra.add_argument("name")
    ra.add_argument("path")
    ra.set_defaults(func=_cmd_root_add)
    rr = root.add_parser("remove", help="stop sharing a folder")
    rr.add_argument("name")
    rr.set_defaults(func=_cmd_root_remove)
    root.add_parser("list", help="list shared folders").set_defaults(func=_cmd_root_list)

    g = sub.add_parser("grant", help="give a user access to a shared folder")
    g.add_argument("username")
    g.add_argument("root")
    g.add_argument("--access", choices=["read", "readwrite"], default="read")
    g.set_defaults(func=_cmd_grant)

    s = sub.add_parser("sessions", help="manage sessions").add_subparsers(dest="sub", required=True)
    sr = s.add_parser("revoke", help="sign out everywhere")
    sr.add_argument("username", nargs="?")
    sr.set_defaults(func=_cmd_revoke)

    pr = sub.add_parser("pair", help="show a one-time QR code that signs a phone in")
    pr.add_argument("username")
    pr.add_argument("--name", default="Phone", help="device name")
    pr.add_argument("--url", help="address the phone uses (default: NUVORA_PUBLIC_URL)")
    pr.set_defaults(func=_cmd_pair)

    dv = sub.add_parser("devices", help="manage paired devices").add_subparsers(dest="sub", required=True)
    dl = dv.add_parser("list", help="list a user's devices")
    dl.add_argument("username")
    dl.set_defaults(func=_cmd_devices_list)
    dr = dv.add_parser("revoke", help="remove a device (deletes its passkeys, signs it out)")
    dr.add_argument("id", type=int)
    dr.set_defaults(func=_cmd_devices_revoke)

    sv = sub.add_parser("service", help="service account tools").add_subparsers(dest="sub", required=True)
    sa = sv.add_parser("acl", help="grant the service account access to shared folders and inbox")
    sa.add_argument("--account", help="default: NUVORA_SERVICE_ACCOUNT")
    sa.add_argument("--dry-run", action="store_true", help="only print the icacls commands")
    sa.add_argument("--remove", action="store_true", help="take the access away again (uninstall)")
    sa.set_defaults(func=_cmd_service_acl)

    sub.add_parser("doctor", help="check the setup against the security checklist"
                   ).set_defaults(func=_cmd_doctor)

    a = sub.add_parser("audit", help="show recent audit log entries")
    a.add_argument("-n", type=int, default=50)
    a.set_defaults(func=_cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(load_settings(args.data_dir), args)
    except admin.AdminError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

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
from nuvora.config import Settings, is_safe_bind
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


def _cmd_root_add(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.add_root(conn, args.name, Path(args.path), default_protected_paths(settings.data_dir))
    print(f"Shared folder {args.name!r} added. Grant access with: nuvora grant <user> {args.name!r}")
    print("It will appear in search after the next index scan (or run: nuvora index).")
    return 0


def _cmd_root_remove(settings: Settings, args: argparse.Namespace) -> int:
    with _conn(settings) as conn:
        admin.remove_root(conn, args.name)
    print(f"Shared folder {args.name!r} removed.")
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


def _cmd_index(settings: Settings, _: argparse.Namespace) -> int:
    from nuvora.indexer import Indexer
    from nuvora.paths import AccessPolicy

    db.init_db(settings.db_path)
    policy = AccessPolicy(tuple(settings.denied_names), settings.show_dotfiles)
    n = Indexer(settings.db_path, policy, 0).scan_all()
    print(f"Indexed {n} files and folders.")
    return 0


def _cmd_serve(settings: Settings, _: argparse.Namespace) -> int:
    if not is_safe_bind(settings.host) and not settings.allow_unsafe_bind:
        print(f"Refusing to listen on {settings.host!r}: only loopback or Tailscale addresses are "
              "allowed. Use `tailscale serve` in front of 127.0.0.1 (see README).", file=sys.stderr)
        return 2
    import uvicorn

    from nuvora.main import create_app

    try:
        app = create_app(settings)
    except PathRejected as exc:
        print(f"Upload inbox {settings.inbox_dir} is not allowed: {exc}. "
              "Set NUVORA_INBOX_DIR to another folder.", file=sys.stderr)
        return 2
    with _conn(settings) as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            print("Warning: no users yet. Create one with: nuvora user add <name> --role owner",
                  file=sys.stderr)
    if not settings.cookie_secure:
        print("Warning: NUVORA_COOKIE_SECURE=false. Use only for local development.", file=sys.stderr)
    uvicorn.run(app, host=settings.host, port=settings.port, server_header=False,
                proxy_headers=True, forwarded_allow_ips="127.0.0.1")
    return 0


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

    a = sub.add_parser("audit", help="show recent audit log entries")
    a.add_argument("-n", type=int, default=50)
    a.set_defaults(func=_cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(Settings(), args)
    except admin.AdminError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

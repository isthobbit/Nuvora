"""The tray app's logic layer (nuvora.desktop.ops). The Tk UI itself is not tested here."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from nuvora import admin, alerts, audit, db
from nuvora.config import Settings
from nuvora.desktop import ops

from .conftest import NO_PROTECTION, PASSWORD, Env, login


@pytest.fixture
def conn(env: Env, monkeypatch: pytest.MonkeyPatch) -> Iterator[sqlite3.Connection]:
    monkeypatch.setattr(ops, "default_protected_paths", lambda _d: NO_PROTECTION)
    c = ops.connect(env.settings)
    yield c
    c.close()


def test_connect_never_creates_a_database(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, data_dir=tmp_path / "nothing-here")
    with pytest.raises(ops.DeskError, match="No Nuvora database"):
        ops.connect(settings)
    assert not settings.db_path.exists()


def test_owner_is_the_owner_account(conn: sqlite3.Connection) -> None:
    who = ops.owner(conn)
    assert (who.username, who.role) == ("alice", "owner")


def test_share_folder_grants_owner_read_only(env: Env, conn: sqlite3.Connection,
                                              tmp_path: Path) -> None:
    music = tmp_path / "Music"
    music.mkdir()
    (music / "song.mp3").write_bytes(b"ID3" + b"0" * 50)
    name, warnings = ops.share_folder(env.settings, conn, music)
    assert (name, warnings) == ("Music", [])
    assert [f.name for f in ops.folders(conn)] == ["Music", "Share"]
    row = conn.execute("SELECT g.access FROM grants g JOIN roots r ON r.id = g.root_id"
                       " WHERE r.name = 'Music'").fetchone()
    assert row["access"] == "read"
    # ...and the owner really sees it through the API.
    login(env.client)
    assert "Music" in [r["name"] for r in env.client.get("/api/roots").json()]


def test_suggested_names_are_valid_and_unique(conn: sqlite3.Connection, tmp_path: Path) -> None:
    odd = tmp_path / "Photos & Videos #1"
    odd.mkdir()
    assert ops.suggest_name(conn, odd) == "Photos Videos 1"
    assert ops.suggest_name(conn, tmp_path / "share") == "share (2)"  # 'Share' is taken


def test_share_folder_refuses_protected_paths(env: Env, tmp_path: Path) -> None:
    c = ops.connect(env.settings)  # real protections: the data folder itself is off-limits
    try:
        with pytest.raises(admin.AdminError):
            ops.share_folder(env.settings, c, env.settings.data_dir)
    finally:
        c.close()


def test_unshare_folder(env: Env, conn: sqlite3.Connection) -> None:
    assert ops.unshare_folder(env.settings, conn, "Share") == []
    assert ops.folders(conn) == []
    with pytest.raises(admin.AdminError):
        ops.unshare_folder(env.settings, conn, "Share")


def test_pairing_needs_a_phone_reachable_address(env: Env, conn: sqlite3.Connection) -> None:
    with pytest.raises(ops.DeskError, match="NUVORA_PUBLIC_URL"):
        ops.start_pairing(env.settings, conn, "Phone")
    local = env.settings.model_copy(update={"public_url": "http://127.0.0.1:8000"})
    with pytest.raises(ops.DeskError):
        ops.start_pairing(local, conn, "Phone")


def test_pairing_lifecycle(env: Env, conn: sqlite3.Connection) -> None:
    settings = env.settings.model_copy(update={"public_url": "https://laptop.example.ts.net"})
    p = ops.start_pairing(settings, conn, "  Pixel  ")
    assert p.url.startswith("https://laptop.example.ts.net/#pair=")
    assert ops.pairing_state(conn, p) == "waiting"

    token = p.url.split("#pair=", 1)[1]
    r = env.client.post("/api/auth/pair", json={"token": token},
                        headers={"Host": "testserver"})
    assert r.status_code == 200, r.text
    assert ops.pairing_state(conn, p) == "used"
    assert [d.name for d in ops.devices(conn)] == ["Pixel"]


def test_closing_the_window_cancels_an_unused_code(env: Env, conn: sqlite3.Connection) -> None:
    settings = env.settings.model_copy(update={"public_url": "https://laptop.example.ts.net"})
    p = ops.start_pairing(settings, conn, "Phone")
    ops.cancel_pairing(conn, p)
    assert ops.pairing_state(conn, p) == "expired"
    token = p.url.split("#pair=", 1)[1]
    assert env.client.post("/api/auth/pair", json={"token": token}).status_code in (400, 401, 403)


def test_expired_code(env: Env, conn: sqlite3.Connection) -> None:
    settings = env.settings.model_copy(update={"public_url": "https://laptop.example.ts.net"})
    p = ops.start_pairing(settings, conn, "Phone")
    conn.execute("UPDATE pairing_codes SET expires_at = ?", (int(time.time()) - 1,))
    conn.commit()
    assert ops.pairing_state(conn, p) == "expired"


def test_new_alerts_since_a_mark(env: Env, conn: sqlite3.Connection) -> None:
    start = alerts.latest_id(conn)
    rows, top = ops.new_alerts(conn, start)
    assert (rows, top) == ([], start)

    r = env.client.post("/api/auth/login", json={"username": "alice", "password": "wrong" * 3})
    assert r.status_code == 401
    audit.record(conn, "pairing.created", "ok", actor=ops.owner(conn).id, target="Tablet")
    audit.record(conn, "auth.login", "ok", target="alice")  # not an alert

    rows, top = ops.new_alerts(conn, start)
    assert [r.message.split(" for ")[0] if r.severity == "warning" else r.message for r in rows] \
        == ["Failed sign-in attempt", "Pairing code created for Tablet"]  # oldest first
    assert top == rows[-1].id
    assert ops.new_alerts(conn, top) == ([], top)
    assert len(ops.recent_alerts(conn)) == 2


def test_web_alerts_still_work_after_the_refactor(env: Env) -> None:
    env.client.post("/api/auth/login", json={"username": "alice", "password": "wrong" * 3})
    login(env.client)
    body = env.client.get("/api/alerts").json()
    assert any(a["severity"] == "warning" and "Failed sign-in" in a["message"]
               for a in body["alerts"])


def test_server_running_false_when_nothing_listens(env: Env) -> None:
    settings = env.settings.model_copy(update={"port": 9})  # discard port: nothing there
    assert ops.server_running(settings, timeout=0.5) is False


def _watch(checks: str, start: float = 1000.0) -> tuple[ops.ServerWatch, list[str | None]]:
    """Feed checks 10 s apart: '.' is a reply, 'x' a failure."""
    w = ops.ServerWatch()
    return w, [w.update(c == ".", start + 10 * i) for i, c in enumerate(checks)]


def test_watch_ignores_brief_failures() -> None:
    w, told = _watch(".x.xxx.")
    assert told == [None] * 7
    assert w.ok is True


def test_watch_reports_a_real_stop_once_and_its_recovery() -> None:
    w, told = _watch(".xxxxxx..")
    assert told == [None, None, None, None, "down", None, None, "up", None]
    assert w.ok is True


def test_watch_allows_time_after_sleep_but_still_reports_a_stop() -> None:
    w, _ = _watch(".xxx")  # three failures, then the laptop sleeps for an hour
    woke = 1030.0 + 3600
    told = [w.update(False, woke + 10 * i) for i in range(10)]
    assert told == [None] * 9 + ["down"]


def test_watch_stays_quiet_when_the_server_was_never_seen_up() -> None:
    w, told = _watch("xxxx.")
    assert told == [None] * 5
    w.reset()
    assert w.ok is None


def test_remove_device(env: Env, conn: sqlite3.Connection) -> None:
    settings = env.settings.model_copy(update={"public_url": "https://laptop.example.ts.net"})
    p = ops.start_pairing(settings, conn, "Old phone")
    env.client.post("/api/auth/pair", json={"token": p.url.split("#pair=", 1)[1]})
    (device,) = ops.devices(conn)
    ops.remove_device(conn, device.id)
    assert ops.devices(conn) == []
    assert env.client.get("/api/auth/me").status_code == 401  # signed out at once


def test_no_owner(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, data_dir=tmp_path / "d")
    db.init_db(settings.db_path)
    c = ops.connect(settings)
    try:
        admin.create_user(c, "bob", PASSWORD, "member")
        with pytest.raises(ops.DeskError, match="No owner"):
            ops.owner(c)
    finally:
        c.close()

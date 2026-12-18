from __future__ import annotations

import os
import time
from pathlib import Path

from .conftest import Env, login


def scan(env: Env) -> int:
    return env.app.state.indexer.scan_all()


def test_index_respects_visibility_rules(env: Env, share: Path) -> None:
    assert scan(env) > 0
    login(env.client)
    names = {h["name"] for h in env.client.get("/api/search", params={"q": "e"}).json()}
    assert "readme.txt" in names
    assert ".secret" not in names and "vault.kdbx" not in names


def test_substring_search(env: Env) -> None:
    scan(env)
    login(env.client)
    hits = env.client.get("/api/search", params={"q": "eadm"}).json()
    assert [(h["name"], h["path"], h["root_name"]) for h in hits] == [
        ("readme.txt", "docs/readme.txt", "Share")
    ]


def test_search_finds_folders_first(env: Env) -> None:
    scan(env)
    login(env.client)
    hits = env.client.get("/api/search", params={"q": "pho"}).json()
    assert hits[0]["name"] == "photos" and hits[0]["kind"] == "dir"


def test_search_kind_filter_and_media_flags(env: Env) -> None:
    scan(env)
    login(env.client)
    hits = env.client.get("/api/search", params={"q": "cat", "kind": "image"}).json()
    assert len(hits) == 1
    assert hits[0]["media"] == "image" and hits[0]["thumb"] and hits[0]["inline"]


def test_fts_syntax_cannot_be_injected(env: Env) -> None:
    scan(env)
    login(env.client)
    for q in ['a" OR "b', "NEAR(x y)", "*", '"""', "name:readme", "100%", "a_b"]:
        assert env.client.get("/api/search", params={"q": q}).status_code == 200


def test_search_only_covers_granted_roots(env: Env) -> None:
    scan(env)
    login(env.client, "bob")
    assert env.client.get("/api/search", params={"q": "readme"}).json() == []
    assert env.client.get("/api/recent").json() == []


def test_rescan_picks_up_changes(env: Env, share: Path) -> None:
    scan(env)
    (share / "docs" / "readme.txt").unlink()
    (share / "docs" / "new-notes.txt").write_text("x")
    scan(env)
    login(env.client)
    assert env.client.get("/api/search", params={"q": "readme"}).json() == []
    assert len(env.client.get("/api/search", params={"q": "new-notes"}).json()) == 1


def test_recent_orders_by_mtime(env: Env, share: Path) -> None:
    now = time.time()
    os.utime(share / "docs" / "readme.txt", (now, now + 100))
    scan(env)
    login(env.client)
    assert env.client.get("/api/recent").json()[0]["name"] == "readme.txt"
    media = env.client.get("/api/recent", params={"kind": "media"}).json()
    assert {h["name"] for h in media} == {"cat.jpg", "movie.mp4"}


def test_dashboard(env: Env) -> None:
    scan(env)
    login(env.client)
    d = env.client.get("/api/dashboard").json()
    (root,) = d["roots"]
    assert root["name"] == "Share" and root["files"] == 4 and root["images"] == 1
    assert root["disk_total"] > 0
    assert d["indexed_at"] is not None
    assert {h["name"] for h in d["recent_media"]} == {"cat.jpg", "movie.mp4"}
    assert {h["name"] for h in d["recent_files"]} == {"readme.txt", "page.svg"}


def test_removed_root_drops_from_index(env: Env) -> None:
    from nuvora import admin, db

    scan(env)
    conn = db.connect(env.settings.db_path)
    admin.remove_root(conn, "Share")
    assert conn.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM files_fts WHERE files_fts MATCH 'readme'").fetchone()[0] == 0
    conn.close()

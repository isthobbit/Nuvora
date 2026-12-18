from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nuvora import admin, db
from nuvora.config import Settings
from nuvora.main import create_app
from nuvora.paths import ProtectedPaths

PASSWORD = "correct horse battery"
NO_PROTECTION = ProtectedPaths((), ())


@pytest.fixture
def share(tmp_path: Path) -> Path:
    """A shared folder plus a sibling 'outside' folder that must never be reachable."""
    root = tmp_path / "share"
    (root / "photos").mkdir(parents=True)
    (root / "photos" / "cat.jpg").write_bytes(b"\xff\xd8\xff" + b"0" * 100)
    (root / "docs").mkdir()
    (root / "docs" / "readme.txt").write_text("hello")
    (root / "page.svg").write_text("<svg onload=alert(1)></svg>")
    (root / "movie.mp4").write_bytes(bytes(range(256)) * 4)
    (root / ".secret").write_text("dotfile")
    (root / "vault.kdbx").write_text("passwords")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret")
    return root


@dataclass
class Env:
    client: TestClient
    settings: Settings
    root_id: int

    @property
    def app(self):
        return self.client.app


@pytest.fixture
def env(tmp_path: Path, share: Path) -> Iterator[Env]:
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path / "data",
        allowed_hosts=["testserver"],
        cookie_secure=False,
        web_dist=tmp_path / "no-web-build",
        inbox_dir=tmp_path / "inbox",
        index_interval_minutes=0,
        max_upload_mb=1,
        upload_min_free_mb=0,
        upload_av_scan=False,
    )
    app = create_app(settings, protected_paths=NO_PROTECTION)
    conn = db.connect(settings.db_path)
    admin.create_user(conn, "alice", PASSWORD, "owner")
    admin.create_user(conn, "bob", PASSWORD, "member")
    root_id = admin.add_root(conn, "Share", share, NO_PROTECTION)
    admin.grant(conn, "alice", "Share")
    conn.close()
    yield Env(TestClient(app), settings, root_id)
    app.state.thumbnailer.close()


def login(client: TestClient, username: str = "alice", password: str = PASSWORD) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]

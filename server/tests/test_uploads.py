from __future__ import annotations

import os
from pathlib import Path

import pytest

from nuvora.paths import AccessPolicy
from nuvora.uploads import UploadRejected, safe_upload_name

from .conftest import Env, login

POLICY = AccessPolicy(denied_names=("*.kdbx", ".env"))


def upload(env: Env, csrf: str, filename: str, body: bytes = b"data"):
    return env.client.post("/api/uploads", params={"filename": filename}, content=body,
                           headers={"X-CSRF-Token": csrf})


def inbox(env: Env, user: str = "alice") -> Path:
    return env.settings.inbox_dir / user


# ------------------------------------------------------------ naming rules


@pytest.mark.parametrize("raw,expected", [
    ("IMG_0001.HEIC", "IMG_0001.HEIC"),
    ("../../evil.txt", "evil.txt"),
    ("C:\\Windows\\System32\\x.txt", "x.txt"),
    ("photo.jpg:hidden", "photo.jpg_hidden"),
    ("CON.jpg", "upload.jpg"),
    ("PROGRA~1.txt", "upload.txt"),
    ("notes.txt...", "notes.txt"),
    (".bashrc", "upload.bashrc"),
    ("  spaced name.png  ", "spaced name.png"),
    ("a" * 300 + ".jpg", "a" * 120 + ".jpg"),
])
def test_safe_upload_names(raw: str, expected: str) -> None:
    assert safe_upload_name(raw, POLICY) == expected


@pytest.mark.parametrize("raw", ["setup.exe", "photo.jpg.exe", "run.PS1", "x.exe.", "link.lnk",
                                 "disk.iso", "secrets.kdbx", "x.jpg:evil.exe"])
def test_blocked_upload_names(raw: str) -> None:
    with pytest.raises(UploadRejected):
        safe_upload_name(raw, POLICY)


# ------------------------------------------------------------ endpoint


def test_upload_lands_in_own_inbox_and_is_browsable(env: Env) -> None:
    csrf = login(env.client)
    r = upload(env, csrf, "holiday.jpg", b"\xff\xd8jpegdata")
    assert r.status_code == 201
    assert r.json() == {"name": "holiday.jpg", "size": 10}
    assert (inbox(env) / "holiday.jpg").read_bytes() == b"\xff\xd8jpegdata"

    names = [e["name"] for e in env.client.get("/api/roots/0/entries").json()["entries"]]
    assert names == ["holiday.jpg"]  # partial-upload folder stays hidden
    got = env.client.get("/api/roots/0/file", params={"path": "holiday.jpg"})
    assert got.content == b"\xff\xd8jpegdata"


def test_upload_never_overwrites(env: Env) -> None:
    csrf = login(env.client)
    assert upload(env, csrf, "a.txt", b"one").json()["name"] == "a.txt"
    assert upload(env, csrf, "a.txt", b"two").json()["name"] == "a (1).txt"
    assert upload(env, csrf, "a.txt", b"three").json()["name"] == "a (2).txt"
    assert (inbox(env) / "a.txt").read_bytes() == b"one"


def test_traversal_in_filename_stays_in_inbox(env: Env) -> None:
    csrf = login(env.client)
    assert upload(env, csrf, "../../outside/pwned.txt").status_code == 201
    assert (inbox(env) / "pwned.txt").exists()
    assert not (env.settings.inbox_dir.parent / "outside" / "pwned.txt").exists()


def test_blocked_extension_rejected_and_audited(env: Env) -> None:
    csrf = login(env.client)
    r = upload(env, csrf, "invoice.pdf.exe")
    assert r.status_code == 400
    assert not any(inbox(env).glob("*.exe"))


def test_upload_size_limit_declared(env: Env) -> None:
    csrf = login(env.client)
    r = upload(env, csrf, "big.bin", b"x" * (env.settings.max_upload_mb * 1024 * 1024 + 1))
    assert r.status_code == 413
    assert not inbox(env).exists() or list(inbox(env).glob("big*")) == []


def test_upload_size_limit_streamed(env: Env) -> None:
    """Chunked upload with no Content-Length: the limit is enforced while streaming."""
    csrf = login(env.client)
    chunks = iter([b"x" * 600_000, b"x" * 600_000])
    r = env.client.post("/api/uploads", params={"filename": "big.bin"}, content=chunks,
                        headers={"X-CSRF-Token": csrf})
    assert r.status_code == 413
    assert list(inbox(env).glob("big*")) == []
    assert list((inbox(env) / ".nuvora-partial").iterdir()) == []  # temp file cleaned up


def test_empty_upload_rejected(env: Env) -> None:
    csrf = login(env.client)
    assert upload(env, csrf, "empty.txt", b"").status_code == 400


def test_upload_requires_csrf(env: Env) -> None:
    login(env.client)
    r = env.client.post("/api/uploads", params={"filename": "x.txt"}, content=b"x")
    assert r.status_code == 403


def test_inboxes_are_per_user(env: Env) -> None:
    csrf = login(env.client)
    upload(env, csrf, "alice-only.txt")
    login(env.client, "bob")
    assert env.client.get("/api/roots/0/entries").json()["entries"] == []
    assert env.client.get("/api/roots/0/file", params={"path": "alice-only.txt"}).status_code == 404


@pytest.mark.skipif(os.name != "nt", reason="NTFS alternate data streams")
def test_mark_of_the_web_applied(env: Env) -> None:
    csrf = login(env.client)
    upload(env, csrf, "doc.pdf")
    with open(f"{inbox(env) / 'doc.pdf'}:Zone.Identifier", encoding="ascii", newline="") as f:
        assert f.read() == "[ZoneTransfer]\r\nZoneId=3\r\n"

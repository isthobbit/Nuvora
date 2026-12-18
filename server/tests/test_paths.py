from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from nuvora.paths import (
    AccessPolicy,
    PathNotFound,
    PathRejected,
    ProtectedPaths,
    default_protected_paths,
    resolve_in_root,
    split_relative,
    validate_root,
)

POLICY = AccessPolicy(denied_names=("*.kdbx", ".ssh"))
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows-specific")


# ------------------------------------------------------------ lexical


@pytest.mark.parametrize("rel", ["", "/", "photos", "photos/cat.jpg", "/photos/", "a b/c-d_e (1).txt"])
def test_accepts_normal_paths(rel: str) -> None:
    split_relative(rel)


@pytest.mark.parametrize(
    "rel",
    [
        "..", "../x", "photos/../..", "photos/./cat.jpg", "photos//cat.jpg",
        "photos\\..\\..",            # backslash separators
        "C:/Windows", "C:", "file.txt:hidden", "file.txt::$DATA",   # drives / ADS
        "CON", "nul.txt", "photos/COM1", "LPT9.log", "AUX ", "CONIN$",  # device names
        "trailing.", "trailing ", "ok/trailing.",                  # Windows strips these
        "PROGRA~1", "photos/MYDOCU~12.TXT",                        # 8.3 short names
        "a\x00b", "a\nb", "what?", "star*", "pipe|x", 'quote"', "<lt", "gt>",
        "x" * 300,
    ],
)
def test_rejects_dangerous_paths(rel: str) -> None:
    with pytest.raises(PathRejected):
        split_relative(rel)


# ------------------------------------------------------------ resolution


def test_resolves_inside_root(share: Path) -> None:
    assert resolve_in_root(share, "photos/cat.jpg", POLICY) == (share / "photos" / "cat.jpg").resolve()
    assert resolve_in_root(share, "", POLICY) == share.resolve()


def test_missing_file_is_not_found(share: Path) -> None:
    with pytest.raises(PathNotFound):
        resolve_in_root(share, "photos/dog.jpg", POLICY)
    with pytest.raises(PathNotFound):
        resolve_in_root(share, "docs/readme.txt/child", POLICY)


@pytest.mark.parametrize("rel", ["../outside/secret.txt", "photos/../../outside", ".secret", "vault.kdbx", "VAULT.KDBX"])
def test_escape_and_denied_names_rejected(share: Path, rel: str) -> None:
    with pytest.raises(PathRejected):
        resolve_in_root(share, rel, POLICY)


def test_dotfiles_allowed_when_enabled(share: Path) -> None:
    assert resolve_in_root(share, ".secret", AccessPolicy(show_dotfiles=True)).name == ".secret"


@windows_only
def test_case_insensitive_on_windows(share: Path) -> None:
    resolved = resolve_in_root(share, "PHOTOS/CAT.JPG", POLICY)
    assert resolved.name == "cat.jpg"  # canonical case returned


@windows_only
def test_junction_escape_rejected(share: Path, tmp_path: Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(tmp_path / "outside"), str(share / "link"))
    with pytest.raises(PathRejected):
        resolve_in_root(share, "link/secret.txt", POLICY)
    with pytest.raises(PathRejected):
        resolve_in_root(share, "link", POLICY)


def test_symlink_escape_rejected(share: Path, tmp_path: Path) -> None:
    try:
        os.symlink(tmp_path / "outside", share / "sym", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks need Developer Mode or admin on Windows")
    with pytest.raises(PathRejected):
        resolve_in_root(share, "sym/secret.txt", POLICY)


@windows_only
def test_hidden_file_rejected(share: Path) -> None:
    hidden = share / "hidden.txt"
    hidden.write_text("x")
    subprocess.run(["attrib", "+h", str(hidden)], check=True)
    with pytest.raises(PathRejected):
        resolve_in_root(share, "hidden.txt", POLICY)


# ------------------------------------------------------------ root registration


def test_validate_root_accepts_normal_folder(share: Path) -> None:
    assert validate_root(share, ProtectedPaths((), ())) == share.resolve()


def test_validate_root_rejects_relative_and_missing(tmp_path: Path) -> None:
    with pytest.raises(PathRejected):
        validate_root(Path("relative/dir"), ProtectedPaths((), ()))
    with pytest.raises(PathRejected):
        validate_root(tmp_path / "nope", ProtectedPaths((), ()))


def test_validate_root_rejects_drive_root() -> None:
    with pytest.raises(PathRejected):
        validate_root(Path(Path.home().anchor), ProtectedPaths((), ()))


def test_validate_root_protected_relations(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / "Pictures").mkdir(parents=True)
    (home / "AppData" / "Local").mkdir(parents=True)
    protected = ProtectedPaths((home,), (home / "AppData",))

    assert validate_root(home / "Pictures", protected)            # inside home: fine
    for bad in (home, tmp_path, home / "AppData", home / "AppData" / "Local"):
        with pytest.raises(PathRejected):
            validate_root(bad, protected)


def test_default_protection_blocks_home_and_appdata(tmp_path: Path) -> None:
    protected = default_protected_paths(tmp_path / "data")
    with pytest.raises(PathRejected):
        validate_root(Path.home(), protected)
    if os.name == "nt":
        with pytest.raises(PathRejected):
            validate_root(Path.home() / "AppData", protected)


@windows_only
def test_validate_root_rejects_junction(tmp_path: Path) -> None:
    import _winapi

    (tmp_path / "real").mkdir()
    _winapi.CreateJunction(str(tmp_path / "real"), str(tmp_path / "jn"))
    with pytest.raises(PathRejected):
        validate_root(tmp_path / "jn", ProtectedPaths((), ()))

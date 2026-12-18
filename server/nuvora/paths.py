"""Safe resolution of client-supplied paths inside shared folders ("roots").

This is the most security-critical module in Nuvora. See docs/DESIGN.md §5.4.

Rules:
  * Clients send a root id plus a relative POSIX path, never an absolute path.
  * Every component is validated lexically (no '..', ':', '\\', device names, ...).
  * The walk never follows symlinks, junctions or other name-surrogate reparse points.
  * Hidden/system files, dotfiles and deny-listed names are invisible.
  * The resolved path must be inside the resolved root AND must round-trip to
    exactly the requested components (catches 8.3 short names and any other
    normalisation the OS performs).
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

IS_WINDOWS = os.name == "nt"

INTERNAL_PREFIX = ".nuvora"
MAX_RELATIVE_PATH = 4096
MAX_COMPONENT = 255
_NAME_SURROGATE_BIT = 0x20000000  # reparse tags that redirect to another path

_RESERVED_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{c}" for c in "123456789¹²³"}
    | {f"LPT{c}" for c in "123456789¹²³"}
)
_FORBIDDEN_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_SHORT_NAME = re.compile(r"^[^.~]{1,6}~\d{1,6}(\.[^.]{1,3})?$")


class PathRejected(Exception):
    """The path is not allowed. The message is for logs only, never for clients."""


class PathNotFound(Exception):
    """The path does not exist."""


def _fold(s: str) -> str:
    return s.casefold() if IS_WINDOWS else s


# ---------------------------------------------------------------- lexical checks


def validate_component(name: str) -> None:
    if not name or name in {".", ".."}:
        raise PathRejected(f"empty or dot component: {name!r}")
    if len(name) > MAX_COMPONENT:
        raise PathRejected("component too long")
    if _FORBIDDEN_CHARS.search(name):
        raise PathRejected(f"forbidden character in {name!r}")
    if name[-1] in " .":
        raise PathRejected(f"trailing dot or space in {name!r}")
    if name.split(".", 1)[0].rstrip(" ").upper() in _RESERVED_DEVICE_NAMES:
        raise PathRejected(f"reserved device name {name!r}")
    if _SHORT_NAME.match(name):
        raise PathRejected(f"8.3 short-name pattern {name!r}")


def split_relative(rel: str) -> list[str]:
    """Split a client path like 'photos/2024' into validated components."""
    if len(rel) > MAX_RELATIVE_PATH:
        raise PathRejected("path too long")
    stripped = rel.strip("/")
    if not stripped:
        return []
    parts = stripped.split("/")
    for part in parts:
        validate_component(part)
    return parts


# ---------------------------------------------------------------- filesystem checks


@dataclass(frozen=True)
class AccessPolicy:
    denied_names: tuple[str, ...] = ()
    show_dotfiles: bool = False

    def is_denied_name(self, name: str) -> bool:
        lowered = name.casefold()
        if lowered.startswith(INTERNAL_PREFIX):  # Nuvora's own working files, always hidden
            return True
        if not self.show_dotfiles and name.startswith("."):
            return True
        return any(fnmatch.fnmatchcase(lowered, pat.casefold()) for pat in self.denied_names)


def is_redirect(st: os.stat_result) -> bool:
    """True for symlinks, junctions and other reparse points that point elsewhere.

    OneDrive cloud placeholders are reparse points too, but not name surrogates,
    so they stay accessible.
    """
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag == 0 or bool(tag & _NAME_SURROGATE_BIT)
    return False


def is_hidden_or_system(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM))


def full_lstat(path: str | os.PathLike[str], st: os.stat_result | None = None) -> os.stat_result:
    """lstat, upgrading cheap DirEntry results that may lack the reparse tag."""
    if st is None or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return os.lstat(path)
    return st


def entry_visible(name: str, st: os.stat_result, policy: AccessPolicy) -> bool:
    try:
        validate_component(name)
    except PathRejected:
        return False
    return not (policy.is_denied_name(name) or is_redirect(st) or is_hidden_or_system(st))


def _is_within(child: Path, parent: Path) -> bool:
    c, p = os.path.normcase(str(child)), os.path.normcase(str(parent))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:  # different drives
        return False


def resolve_in_root(root: Path, rel: str, policy: AccessPolicy) -> Path:
    """Resolve `rel` inside `root`, or raise PathRejected / PathNotFound."""
    parts = split_relative(rel)
    try:
        real_root = Path(os.path.realpath(root, strict=True))
    except OSError as exc:
        raise PathNotFound("root unavailable") from exc

    current = Path(root)
    for part in parts:
        if policy.is_denied_name(part):
            raise PathRejected(f"denied name {part!r}")
        current = current / part
        try:
            st = os.lstat(current)
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise PathNotFound(str(current)) from exc
        except OSError as exc:
            raise PathRejected(f"lstat failed: {exc}") from exc
        if is_redirect(st):
            raise PathRejected(f"link or junction at {part!r}")
        if is_hidden_or_system(st):
            raise PathRejected(f"hidden or system entry {part!r}")

    try:
        real = Path(os.path.realpath(current, strict=True))
    except OSError as exc:
        raise PathNotFound(str(current)) from exc

    if not _is_within(real, real_root):
        raise PathRejected("escapes root")
    rel_parts = real.relative_to(real_root).parts if real != real_root else ()
    if [_fold(p) for p in rel_parts] != [_fold(p) for p in parts]:
        raise PathRejected(f"non-canonical path: {rel_parts!r} != {parts!r}")
    return real


# ---------------------------------------------------------------- root registration


@dataclass(frozen=True)
class ProtectedPaths:
    # May share folders *inside* these, but never the folder itself or anything above it.
    no_ancestor_or_equal: tuple[Path, ...]
    # May not be shared, contained in, or contain a shared folder.
    no_overlap: tuple[Path, ...]


def default_protected_paths(data_dir: Path) -> ProtectedPaths:
    home = Path.home()
    # Every profile on the machine, not just ours: under the service account, home is
    # C:\Users\NuvoraSvc but the folders being shared live in the owner's profile.
    profiles = [home]
    try:
        profiles += [p for p in home.parent.iterdir() if p != home and p.is_dir()]
    except OSError:
        pass
    overlap = [p / name for p in profiles for name in ("AppData", ".ssh", ".gnupg", ".aws", ".config")]
    overlap.append(data_dir)
    for var in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        if value := os.environ.get(var):
            overlap.append(Path(value))
    if not IS_WINDOWS:
        overlap += [Path(p) for p in ("/etc", "/usr", "/bin", "/sbin", "/var", "/boot", "/root", "/proc", "/sys", "/dev")]
    return ProtectedPaths(tuple(profiles), tuple(overlap))


def validate_root(path: Path, protected: ProtectedPaths) -> Path:
    """Check that `path` is safe to share; return its resolved form."""
    if not path.is_absolute():
        raise PathRejected("folder path must be absolute")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PathRejected("folder does not exist") from exc
    if is_redirect(st):
        raise PathRejected("folder is a link or junction; share its target instead")
    real = Path(os.path.realpath(path, strict=True))
    if not real.is_dir():
        raise PathRejected("not a folder")
    if real.parent == real:
        raise PathRejected("cannot share a whole drive")
    for p in protected.no_ancestor_or_equal:
        if _is_within(Path(os.path.realpath(p)), real):
            raise PathRejected(f"would expose {p}; share a sub-folder instead")
    for p in protected.no_overlap:
        cp = Path(os.path.realpath(p))
        if _is_within(cp, real) or _is_within(real, cp):
            raise PathRejected(f"overlaps protected location {p}")
    return real

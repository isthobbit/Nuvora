"""Runtime configuration, read from NUVORA_* environment variables or a .env file."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_REPO_WEB_DIST = Path(__file__).resolve().parents[2] / "web" / "dist"

# Tailscale address ranges (CGNAT IPv4 and the Tailscale ULA IPv6 prefix).
TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

DEFAULT_DENIED_NAMES = [
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker",
    ".env", ".env.*", "*.kdbx", "*.kdb", "*.pem", "*.key", "*.pfx", "*.p12",
    "id_rsa*", "id_ecdsa*", "id_ed25519*",
    "desktop.ini", "thumbs.db", "$recycle.bin", "system volume information",
]


def _default_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) if base else Path.home() / ".local" / "share") / "Nuvora"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NUVORA_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default_factory=_default_data_dir)
    host: str = "127.0.0.1"
    port: int = 8000
    # Host header allow-list (DNS-rebinding protection). Add your *.ts.net name here.
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])
    # Only set to false for plain-http development on localhost.
    cookie_secure: bool = True
    session_idle_minutes: int = 30
    session_absolute_hours: int = 24 * 7
    login_max_failures: int = 5
    login_lockout_seconds: int = 30
    allow_unsafe_bind: bool = False
    web_dist: Path | None = None
    denied_names: list[str] = Field(default_factory=lambda: list(DEFAULT_DENIED_NAMES))
    show_dotfiles: bool = False

    # Uploads land in <inbox_dir>/<username>, the only place the server writes.
    inbox_dir: Path = Field(default_factory=lambda: Path.home() / "Nuvora Inbox")
    uploads_enabled: bool = True
    max_upload_mb: int = 4096
    upload_min_free_mb: int = 1024

    # Search index: full rescan interval (0 disables the background scanner).
    index_interval_minutes: int = 15

    thumbnail_workers: int = 2
    ffmpeg_path: Path | None = None  # auto-detected on PATH when unset

    # Phase 3: devices, passkeys and re-authentication.
    # The address phones use, e.g. https://laptop.tail1234.ts.net (put into pairing QR codes).
    public_url: str | None = None
    reauth_minutes: int = 5  # how long a fresh sign-in unlocks sensitive actions
    pairing_minutes: int = 10  # lifetime of a one-time pairing code
    # Low-privilege Windows account the server runs as (set by the service installer).
    service_account: str | None = None
    # Android app: how long one unlock lasts at most, and how long offline files stay
    # readable on a phone that hasn't reached the server (after that the app wipes them).
    app_session_hours: int = 12
    app_offline_days: int = 30
    # Extra Microsoft Defender scan of each upload before it is kept (when Defender exists).
    upload_av_scan: bool = True
    av_scan_timeout_seconds: int = 120
    max_json_kb: int = 64  # request body limit for every JSON endpoint
    # Server log (errors and startup; no per-request access log). Used when run as a service.
    log_file: Path | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "nuvora.db"

    @property
    def cookie_name(self) -> str:
        # The __Host- prefix makes browsers enforce Secure, Path=/ and no Domain.
        return "__Host-nuvora_session" if self.cookie_secure else "nuvora_session"

    def resolved_web_dist(self) -> Path | None:
        candidate = self.web_dist or _REPO_WEB_DIST
        return candidate if (candidate / "index.html").is_file() else None


def load_settings(data_dir: Path | None = None) -> Settings:
    """Settings from the environment, `./.env` and `<data_dir>/nuvora.env` (which wins).

    `<data_dir>/nuvora.env` is written by the service installer and sits in a folder only
    administrators, the service account and the owner can modify.
    """
    if data_dir is None:
        env_dir = os.environ.get("NUVORA_DATA_DIR")
        base = Path(env_dir) if env_dir else _default_data_dir()
    else:
        base = data_dir
    kwargs: dict = {"_env_file": (".env", base / "nuvora.env")}
    if data_dir is not None:
        kwargs["data_dir"] = data_dir
    return Settings(**kwargs)


def is_safe_bind(host: str) -> bool:
    """True if `host` is loopback or a Tailscale address, never a LAN or public interface."""
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    if ip.version == 4:
        return ip in TAILSCALE_V4
    return ip in TAILSCALE_V6

"""Application factory and security middleware."""

from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from nuvora import __version__, db
from nuvora.api import account, activity, app as app_api, auth, files, library, uploads
from nuvora.av import find_scanner
from nuvora.challenges import ChallengeStore
from nuvora.config import Settings
from nuvora.deps import SAFE_METHODS
from nuvora.indexer import Indexer
from nuvora.paths import AccessPolicy, ProtectedPaths, default_protected_paths, validate_root
from nuvora.security import LoginRateLimiter
from nuvora.thumbs import Thumbnailer
from nuvora.uploads import validate_inbox_base

APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
STATIC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}


def _host_allowed(host: str | None, allowed: list[str]) -> bool:
    if not host:
        return False
    host = host.lower()
    for pattern in allowed:
        pattern = pattern.lower()
        if pattern == "*" or host == pattern:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]):
            return True
    return False


def create_app(settings: Settings | None = None,
               protected_paths: ProtectedPaths | None = None) -> FastAPI:
    settings = settings or Settings()
    db.init_db(settings.db_path)

    if settings.uploads_enabled:
        # The inbox gets the same "never somewhere sensitive" checks as shared folders.
        validate_inbox_base(settings.inbox_dir)
        validate_root(settings.inbox_dir,
                      protected_paths or default_protected_paths(settings.data_dir))

    policy = AccessPolicy(tuple(settings.denied_names), settings.show_dotfiles)
    indexer = Indexer(settings.db_path, policy, settings.index_interval_minutes)
    thumbnailer = Thumbnailer(settings.data_dir / "thumbs", settings.ffmpeg_path,
                              settings.thumbnail_workers)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        indexer.start()
        try:
            yield
        finally:
            indexer.stop()
            thumbnailer.close()

    app = FastAPI(title="Nuvora", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.policy = policy
    app.state.indexer = indexer
    app.state.thumbnailer = thumbnailer
    app.state.limiter = LoginRateLimiter(settings.login_max_failures, settings.login_lockout_seconds)
    app.state.challenges = ChallengeStore()
    app.state.av_scanner = find_scanner() if settings.upload_av_scan else None
    max_json = settings.max_json_kb * 1024

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        # Cross-origin writes are refused outright (CSRF defence in depth).
        if request.method not in SAFE_METHODS and "origin" in request.headers:
            if not _host_allowed(urlsplit(request.headers["origin"]).hostname, settings.allowed_hosts):
                return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
        # Small, bounded bodies for every JSON endpoint (uploads stream with their own limit).
        if (request.method not in SAFE_METHODS and request.url.path.startswith("/api/")
                and request.url.path != "/api/uploads"):
            length = request.headers.get("content-length")
            if length is None and "transfer-encoding" in request.headers:
                return JSONResponse({"detail": "Content-Length required"}, status_code=411)
            if length is not None and (not length.isdigit() or int(length) > max_json):
                return JSONResponse({"detail": "Request too large"}, status_code=413)

        response = await call_next(request)
        headers = response.headers
        headers.setdefault("Content-Security-Policy", APP_CSP)
        for name, value in STATIC_HEADERS.items():
            headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            headers.setdefault("Cache-Control", "no-store")
        if request.url.scheme == "https":
            headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    # Added last = outermost: bad Host headers are rejected before anything else runs.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    app.include_router(auth.router)
    app.include_router(files.router)
    app.include_router(uploads.router)
    app.include_router(library.router)
    app.include_router(account.router)
    app.include_router(activity.router)
    app.include_router(app_api.router)

    @app.get("/api/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"status": "ok"}

    if dist := settings.resolved_web_dist():
        app.mount("/", StaticFiles(directory=dist, html=True), name="web")

    return app

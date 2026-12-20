"""Thumbnail and preview generation.

Image decoders are attack surface, so decoding happens in a separate worker
process (a crash or hang cannot take the server down) with Pillow's
decompression-bomb protection escalated to a hard error. Results are cached on
disk, keyed by path + mtime + size; failures are cached too so a bad file is
not re-decoded on every request.
"""

from __future__ import annotations

import hashlib
import multiprocessing
import os
import secrets
import shutil
import subprocess
import threading
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path

from nuvora.media import IMAGE_EXTS, VIDEO_EXTS

SIZES = {"thumb": 320, "preview": 1440}
# Previews are progressive (they sharpen while loading) at a lower quality: on a
# phone screen the difference is invisible and the file is about a third smaller.
# The cache key contains max_px, so changing a size regenerates its cached files.
_JPEG = {320: {"quality": 82}, 1440: {"quality": 75, "progressive": True}}
TIMEOUT_SECONDS = 30


class ThumbnailError(Exception):
    pass


def render_image(src: str, dst: str, max_px: int) -> None:
    """Runs inside a worker process."""
    import warnings

    from PIL import Image, ImageOps

    try:
        import pillow_heif

        pillow_heif.register_heif_opener()
    except ImportError:  # pragma: no cover
        pass

    warnings.simplefilter("error", Image.DecompressionBombWarning)
    with Image.open(src) as original:
        original.draft("RGB", (max_px, max_px))  # fast JPEG downscale while decoding
        im = ImageOps.exif_transpose(original)
        im.thumbnail((max_px, max_px))
        if im.mode in ("RGBA", "LA", "P"):
            im = im.convert("RGBA")
            background = Image.new("RGB", im.size, (255, 255, 255))
            background.paste(im, mask=im.getchannel("A"))
            im = background
        elif im.mode != "RGB":
            im = im.convert("RGB")
        im.save(dst, "JPEG", optimize=True, **_JPEG.get(max_px, {"quality": 82}))


class Thumbnailer:
    def __init__(self, cache_dir: Path, ffmpeg: Path | str | None, workers: int = 2) -> None:
        self.cache_dir = cache_dir
        self.ffmpeg = str(ffmpeg) if ffmpeg else shutil.which("ffmpeg")
        self.workers = max(1, workers)
        self._pool: ProcessPoolExecutor | None = None
        self._lock = threading.Lock()
        self._ffmpeg_slots = threading.Semaphore(self.workers)

    @property
    def video_supported(self) -> bool:
        return self.ffmpeg is not None

    def get(self, src: Path, st: os.stat_result, size: str) -> Path:
        max_px = SIZES[size]
        key = hashlib.sha256(
            f"{src}|{st.st_mtime_ns}|{st.st_size}|{max_px}".encode()
        ).hexdigest()
        out = self.cache_dir / key[:2] / f"{key}.jpg"
        failed = out.with_suffix(".fail")
        if out.exists():
            return out
        if failed.exists():
            raise ThumbnailError("previously failed")

        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(f"{key}.{secrets.token_hex(4)}.tmp")
        ext = src.suffix.lower()
        try:
            if ext in IMAGE_EXTS:
                self._image(src, tmp, max_px)
            elif ext in VIDEO_EXTS and self.ffmpeg:
                self._video(src, tmp, max_px)
            else:
                raise ThumbnailError("unsupported type")
            os.replace(tmp, out)
        except ThumbnailError:
            failed.touch()
            raise
        finally:
            tmp.unlink(missing_ok=True)
        return out

    def _executor(self) -> ProcessPoolExecutor:
        with self._lock:
            if self._pool is None:
                self._pool = ProcessPoolExecutor(
                    max_workers=self.workers, mp_context=multiprocessing.get_context("spawn")
                )
            return self._pool

    def _image(self, src: Path, tmp: Path, max_px: int) -> None:
        future = self._executor().submit(render_image, str(src), str(tmp), max_px)
        try:
            future.result(timeout=TIMEOUT_SECONDS)
        except FutureTimeout as exc:
            raise ThumbnailError("timed out") from exc
        except BrokenProcessPool as exc:
            with self._lock:
                self._pool = None  # a worker died; start fresh next time
            raise ThumbnailError("worker crashed") from exc
        except Exception as exc:  # decoder errors, bombs, unsupported formats
            raise ThumbnailError(f"{type(exc).__name__}: {exc}") from exc

    def _video(self, src: Path, tmp: Path, max_px: int) -> None:
        # protocol_whitelist=file stops crafted inputs (e.g. HLS playlists) fetching URLs.
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        with self._ffmpeg_slots:
            for seek in ("1", "0"):  # very short clips have no frame at 1s
                cmd = [
                    self.ffmpeg, "-hide_banner", "-loglevel", "error", "-nostdin",
                    "-protocol_whitelist", "file", "-ss", seek, "-i", f"file:{src}",
                    "-frames:v", "1",
                    "-vf", f"scale={max_px}:{max_px}:force_original_aspect_ratio=decrease",
                    "-f", "image2", "-c:v", "mjpeg", "-q:v", "4", "-y", str(tmp),
                ]
                try:
                    subprocess.run(cmd, capture_output=True, timeout=TIMEOUT_SECONDS,
                                   check=False, creationflags=flags)
                except subprocess.TimeoutExpired as exc:
                    raise ThumbnailError("ffmpeg timed out") from exc
                if tmp.exists() and tmp.stat().st_size > 0:
                    return
        raise ThumbnailError("ffmpeg produced no frame")

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                self._pool.shutdown(wait=False, cancel_futures=True)
                self._pool = None

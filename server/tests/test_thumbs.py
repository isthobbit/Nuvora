from __future__ import annotations

import io
from pathlib import Path

import pytest
from PIL import Image

from .conftest import Env, login


def thumb(env: Env, path: str, size: str = "thumb"):
    return env.client.get(f"/api/roots/{env.root_id}/thumb", params={"path": path, "size": size})


def test_jpeg_thumbnail(env: Env, share: Path) -> None:
    Image.new("RGB", (2000, 1000), "red").save(share / "photos" / "big.jpg", quality=90)
    login(env.client)
    r = thumb(env, "photos/big.jpg")
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/jpeg"
    assert "private" in r.headers["cache-control"]
    assert "sandbox" in r.headers["content-security-policy"]
    with Image.open(io.BytesIO(r.content)) as im:
        assert max(im.size) == 320 and im.size == (320, 160)

    preview = thumb(env, "photos/big.jpg", "preview")
    with Image.open(io.BytesIO(preview.content)) as im:
        assert im.size == (1440, 720)
        assert im.info.get("progressive")  # sharpens while it loads on a slow link


def test_exif_orientation_applied(env: Env, share: Path) -> None:
    exif = Image.Exif()
    exif[0x0112] = 6  # rotate 90° CW
    Image.new("RGB", (400, 200), "blue").save(share / "rot.jpg", exif=exif)
    login(env.client)
    with Image.open(io.BytesIO(thumb(env, "rot.jpg").content)) as im:
        assert im.size[1] > im.size[0]


def test_png_with_transparency(env: Env, share: Path) -> None:
    Image.new("RGBA", (100, 100), (0, 0, 0, 0)).save(share / "clear.png")
    login(env.client)
    with Image.open(io.BytesIO(thumb(env, "clear.png").content)) as im:
        assert im.getpixel((50, 50)) == (255, 255, 255)  # composited onto white


def test_heic_thumbnail(env: Env, share: Path) -> None:
    pillow_heif = pytest.importorskip("pillow_heif")
    pillow_heif.register_heif_opener()
    try:
        Image.new("RGB", (640, 480), "green").save(share / "IMG_0001.HEIC")
    except Exception:
        pytest.skip("HEIF encoder not available")
    login(env.client)
    r = thumb(env, "IMG_0001.HEIC")
    assert r.status_code == 200
    with Image.open(io.BytesIO(r.content)) as im:
        assert im.format == "JPEG" and im.size == (320, 240)

    listing = env.client.get(f"/api/roots/{env.root_id}/entries").json()
    heic = next(e for e in listing["entries"] if e["name"] == "IMG_0001.HEIC")
    assert heic["media"] == "image" and heic["thumb"] and not heic["inline"]


def test_corrupt_image_fails_cleanly_and_is_cached(env: Env, share: Path) -> None:
    (share / "broken.jpg").write_bytes(b"\xff\xd8\xff not really a jpeg")
    login(env.client)
    assert thumb(env, "broken.jpg").status_code == 404
    assert list((env.settings.data_dir / "thumbs").rglob("*.fail"))
    assert thumb(env, "broken.jpg").status_code == 404  # served from failure cache


def test_decompression_bomb_rejected(env: Env, share: Path) -> None:
    # 400 megapixels of 1-bit pixels compresses to a tiny PNG.
    Image.new("1", (20000, 20000)).save(share / "bomb.png", optimize=True)
    assert (share / "bomb.png").stat().st_size < 1_000_000
    login(env.client)
    assert thumb(env, "bomb.png").status_code == 404


def test_thumb_for_non_media_and_traversal(env: Env) -> None:
    login(env.client)
    assert thumb(env, "docs/readme.txt").status_code == 404
    assert thumb(env, "../outside/secret.txt").status_code == 404


def test_video_without_ffmpeg_has_no_thumb_flag(env: Env) -> None:
    if env.app.state.thumbnailer.video_supported:
        pytest.skip("ffmpeg installed")
    login(env.client)
    listing = env.client.get(f"/api/roots/{env.root_id}/entries").json()
    movie = next(e for e in listing["entries"] if e["name"] == "movie.mp4")
    assert movie["media"] == "video" and not movie["thumb"] and movie["inline"]

"""The tray icon, drawn at runtime so its colour can show the server's state."""

from __future__ import annotations

from PIL import Image, ImageDraw, ImageFont

COLORS = {"ok": "#0f766e", "warn": "#d97706", "down": "#b91c1c", "unknown": "#6b7280"}


def image(state: str, size: int = 64) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, size - 3, size - 3), radius=size // 5,
                        fill=COLORS.get(state, COLORS["unknown"]))
    try:
        font = ImageFont.truetype("segoeuib.ttf", int(size * 0.66))
    except OSError:
        font = ImageFont.load_default()
    d.text((size / 2, size / 2), "N", fill="white", font=font, anchor="mm")
    return img


def save_ico(path: str) -> None:
    """The Start-menu shortcut's icon (used by deploy/windows/NuvoraTray.ps1)."""
    image("ok", 256).save(path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (256, 256)])


if __name__ == "__main__":
    import sys

    save_ico(sys.argv[1])

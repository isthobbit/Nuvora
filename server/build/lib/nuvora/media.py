"""File-type classification. Extensions only: content is never sniffed to decide rendering."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Kind = Literal["dir", "image", "video", "audio", "document", "other"]
Media = Literal["image", "video", "audio"]

# Only these types are ever rendered by the browser; everything else downloads.
INLINE_TYPES: dict[str, str] = {
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif",
    ".webp": "image/webp", ".avif": "image/avif",
    ".mp4": "video/mp4", ".m4v": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime",
    ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".wav": "audio/wav", ".ogg": "audio/ogg",
}

IMAGE_EXTS = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".bmp",
                        ".tif", ".tiff", ".heic", ".heif"})
VIDEO_EXTS = frozenset({".mp4", ".m4v", ".mov", ".webm", ".mkv", ".avi", ".3gp", ".wmv"})
AUDIO_EXTS = frozenset({".mp3", ".m4a", ".wav", ".ogg", ".flac", ".aac", ".wma"})
DOCUMENT_EXTS = frozenset({".pdf", ".txt", ".md", ".rtf", ".csv", ".doc", ".docx", ".xls",
                           ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".epub"})


def kind_for(ext: str) -> Kind:
    ext = ext.lower()
    if ext in IMAGE_EXTS:
        return "image"
    if ext in VIDEO_EXTS:
        return "video"
    if ext in AUDIO_EXTS:
        return "audio"
    if ext in DOCUMENT_EXTS:
        return "document"
    return "other"


@dataclass(frozen=True)
class MediaInfo:
    media: Media | None   # how the viewer should treat it
    thumb: bool           # server can render a thumbnail / preview
    inline: bool          # server will serve the original inline


def media_info(ext: str, video_thumbs: bool) -> MediaInfo:
    ext = ext.lower()
    kind = kind_for(ext)
    media: Media | None = kind if kind in ("image", "video", "audio") else None  # type: ignore[assignment]
    thumb = kind == "image" or (kind == "video" and video_thumbs)
    return MediaInfo(media, thumb, ext in INLINE_TYPES)

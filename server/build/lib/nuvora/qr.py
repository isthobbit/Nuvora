"""QR codes for device pairing and authenticator-app setup."""

from __future__ import annotations

import io

import segno


def svg_data_uri(text: str) -> str:
    # Our own generated SVG, delivered as a data: URI for an <img> (no script can run).
    return segno.make(text, error="m").svg_data_uri(scale=6, border=2, dark="#111", light="#fff")


def terminal(text: str) -> str:
    out = io.StringIO()
    segno.make(text, error="m").terminal(out=out, compact=True, border=2)
    return out.getvalue()

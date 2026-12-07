from __future__ import annotations

import io

from PIL import Image, ImageChops


def load(data: bytes) -> Image.Image:
    im = Image.open(io.BytesIO(data))
    im.load()
    return im


def diff_bbox(a: bytes, b: bytes) -> tuple[int, int, int, int] | None:
    ia, ib = load(a).convert("RGBA"), load(b).convert("RGBA")
    assert ia.size == ib.size
    return ImageChops.difference(ia, ib).getbbox(alpha_only=False)

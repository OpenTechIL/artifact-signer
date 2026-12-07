"""Decode, watermark, re-encode helpers (ARCHITECTURE §3.6)."""

from __future__ import annotations

import io
import math
import warnings
from dataclasses import dataclass
from importlib import resources
from typing import Literal

from PIL import Image, ImageDraw, ImageFont, ImageOps, UnidentifiedImageError, features

from ..config import ImageConfig
from ..errors import UnsupportedInput
from .base import SignContext

Mode = Literal["corner", "tiled"]
BUNDLED_FONT = "DejaVuSans.ttf"


def watermark_mode(ctx: SignContext) -> Mode | None:
    """The watermark to draw, or None (watermark 'none', or re-signing: never draw twice)."""
    if ctx.options.resign:
        return None
    mode = ctx.options.watermark or ctx.image.watermark
    return None if mode == "none" else mode


def should_watermark(ctx: SignContext) -> bool:
    return watermark_mode(ctx) is not None


def open_image(data: bytes) -> Image.Image:
    """Decode an image. Decompression-bomb *warnings* are errors here (review M-3/L-6)."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            im = Image.open(io.BytesIO(data))
            im.load()
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as e:
        raise UnsupportedInput(f"image too large (decompression-bomb guard): {e}") from None
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as e:
        raise UnsupportedInput(f"cannot decode image: {e}") from None
    return im


@dataclass
class Decoded:
    image: Image.Image
    icc: bytes | None
    dpi: tuple[float, float] | None
    exif: Image.Exif
    transposed: bool
    src_mode: str


def decode_for_watermark(data: bytes) -> Decoded:
    im = open_image(data)
    icc = im.info.get("icc_profile")
    dpi = im.info.get("dpi")
    exif = im.getexif()
    src_mode = im.mode
    orientation = exif.get(0x0112, 1)
    transposed = False
    if orientation not in (None, 1):
        t = ImageOps.exif_transpose(im)
        if t is not None:
            im = t
            transposed = True
    if transposed:
        exif[0x0112] = 1
    return Decoded(
        im,
        icc if isinstance(icc, bytes) else None,
        (float(dpi[0]), float(dpi[1])) if dpi else None,
        exif,
        transposed,
        src_mode,
    )


def _font(
    cfg: ImageConfig, size: int, warnings: list[str] | None = None
) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    if not features.check("freetype2"):
        raise UnsupportedInput("Pillow was built without FreeType; cannot draw the watermark")
    if cfg.font_path:
        try:
            return ImageFont.truetype(cfg.font_path, size)
        except OSError as e:
            raise UnsupportedInput(f"cannot load image.font_path {cfg.font_path!r}: {e}") from None
    ref = resources.files("sign_artifacts") / "fonts" / BUNDLED_FONT
    try:
        with resources.as_file(ref) as fp:
            return ImageFont.truetype(str(fp), size)
    except OSError:
        if warnings is not None and not any("bundled font" in w for w in warnings):
            warnings.append("bundled font DejaVuSans.ttf missing; using Pillow's default font")
        return ImageFont.load_default(size=size)


def _tiled_layer(
    size: tuple[int, int],
    text: str,
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
    tw: float,
    th: float,
    opacity: float,
) -> Image.Image:
    w, h = size
    d = math.ceil(math.hypot(w, h))
    layer = Image.new("RGBA", (d, d), (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    step_x, step_y = max(1, round(tw * 1.6)), max(1, round(th * 4))
    fill = (255, 255, 255, round(opacity * 255))
    for row, y in enumerate(range(0, d, step_y)):
        offset = step_x // 2 if row % 2 else 0
        for x in range(-step_x + offset, d, step_x):
            draw.text((x, y), text, font=font, fill=fill)
    layer = layer.rotate(30, resample=Image.Resampling.BICUBIC)
    left, top = (d - w) // 2, (d - h) // 2
    return layer.crop((left, top, left + w, top + h))


def draw_watermark(
    im: Image.Image,
    text: str,
    cfg: ImageConfig,
    mode: Mode = "corner",
    warnings: list[str] | None = None,
) -> Image.Image:
    """Draw ``text`` on ``im`` (corner mark, optionally over a tiled diagonal repeat).

    Returns RGB for RGB input, RGBA otherwise. Dimensions are unchanged.
    """
    keep_rgb = im.mode == "RGB"
    base = im.convert("RGBA")
    w, h = base.size
    m = min(w, h)
    size = max(10, round(m * cfg.scale))
    margin = max(4, round(m * 0.02))
    overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    while True:
        stroke = max(1, size // 15)
        font = _font(cfg, size, warnings)
        left, top, right, bottom = draw.textbbox((0, 0), text, font=font, stroke_width=stroke)
        tw, th = right - left, bottom - top
        if tw <= w - 2 * margin and th <= h - 2 * margin:
            break
        if size <= 6:
            raise UnsupportedInput("image too small for the notice; use --no-watermark")
        size -= 1
    if mode == "tiled":
        base = Image.alpha_composite(
            base, _tiled_layer(base.size, text, font, tw, th, cfg.tiled_opacity)
        )
    pos = cfg.position
    x = margin - left if pos.endswith("left") else w - margin - tw - left
    y = margin - top if pos.startswith("top") else h - margin - th - top
    a = round(cfg.opacity * 255)
    draw.text(
        (x, y),
        text,
        font=font,
        fill=(255, 255, 255, a),
        stroke_width=stroke,
        stroke_fill=(0, 0, 0, a),
    )
    out = Image.alpha_composite(base, overlay)
    return out.convert("RGB") if keep_rgb else out


def prepare_mode(im: Image.Image, ctx: SignContext, *, allow_alpha: bool) -> Image.Image:
    if im.mode in ("I;16", "I;16B", "I;16L", "I", "F"):
        ctx.warnings.append(f"{ctx.source_name}: {im.mode} image converted to 8-bit RGBA")
        im = im.convert("I").point(lambda v: v * (1 / 256)).convert("L")
    if im.mode == "RGB":
        return im
    if im.mode == "RGBA" and allow_alpha:
        return im
    if not allow_alpha:
        return im.convert("RGB")
    return im.convert("RGBA")

"""WebP handler: notice + metadata embedded, signature always in a sidecar (ARCHITECTURE §3.4)."""

from __future__ import annotations

import io
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ..errors import UnsupportedInput
from ..exif import sanitize_exif
from ..xmp import build_xmp_packet, summarize_xmp
from .base import Extracted, SignContext
from .image_common import (
    decode_for_watermark,
    draw_watermark,
    open_image,
    prepare_mode,
    watermark_mode,
)
from .sidecar import DETACHED_CANON

if TYPE_CHECKING:
    from ..statement import Statement


def _riff_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    out, pos = [], 12
    while pos + 8 <= len(data):
        fourcc = data[pos : pos + 4]
        size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        out.append((fourcc, data[pos + 8 : pos + 8 + size]))
        pos += 8 + size + (size & 1)
    return out


class WebpHandler:
    format_id: ClassVar[str] = "webp"
    canon_id: ClassVar[str] = DETACHED_CANON
    extensions: ClassVar[frozenset[str]] = frozenset({".webp"})
    embeds_signature: ClassVar[bool] = False

    def detect(self, data: bytes, path: Path) -> bool:
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"

    def check_supported(self, data: bytes, path: Path) -> None:
        im = open_image(data)
        if getattr(im, "n_frames", 1) > 1:
            raise UnsupportedInput("animated WebP is not supported; use --sidecar-only")

    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        # Notice and metadata are written in a single Pillow save in apply_metadata.
        return data

    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        lossless = any(c == b"VP8L" for c, _ in _riff_chunks(data))
        mode = watermark_mode(ctx)
        d = decode_for_watermark(data) if mode is not None else None
        if d is not None:
            im = prepare_mode(d.image, ctx, allow_alpha=True)
            im = draw_watermark(
                im, ctx.notice.image_text, ctx.image, mode or "corner", ctx.warnings
            )
            src_exif, icc = d.exif, d.icc
        else:
            im = open_image(data)
            src_exif, icc = im.getexif(), im.info.get("icc_profile")
            if not lossless:
                ctx.warnings.append(f"{ctx.source_name}: lossy WebP re-encoded to rewrite metadata")
        kw: dict[str, object] = {"exif": sanitize_exif(src_exif, ctx), "xmp": build_xmp_packet(ctx)}
        if icc:
            kw["icc_profile"] = icc
        if lossless:
            kw["lossless"] = True
        else:
            kw["quality"] = 95
        buf = io.BytesIO()
        im.save(buf, "WEBP", **kw)
        out = buf.getvalue()
        if not any(c == b"XMP " for c, _ in _riff_chunks(out)):
            ctx.warnings.append(
                f"{ctx.source_name}: this Pillow build did not write WebP XMP; EXIF only"
            )
        return out

    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes:
        return data

    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes:
        raise NotImplementedError("WebP signatures always go to a .sig sidecar")

    def extract_signature(self, data: bytes, path: Path) -> Extracted | None:
        return None

    def strip_signature(self, data: bytes, path: Path) -> bytes:
        return data

    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]:
        meta: dict[str, object] = {}
        for c, body in _riff_chunks(data):
            if c == b"XMP ":
                meta["xmp"] = summarize_xmp(body)
            elif c == b"EXIF":
                from ..exif import load_exif

                e = load_exif(body)
                if e is not None:
                    meta["exif"] = {
                        k: str(e.get(t))
                        for k, t in (("Artist", 0x013B), ("Copyright", 0x8298))
                        if e.get(t) is not None
                    }
        return meta

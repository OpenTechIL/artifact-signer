"""JPEG segment codec + handler (format=jpeg, canon=jpeg-app11/v1; ARCHITECTURE §3.3)."""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ..errors import MalformedSignature, MultipleSignatures, UnsupportedInput
from ..exif import EXIF_PREFIX, load_exif, sanitize_exif
from ..xmp import build_xmp_packet, summarize_xmp
from .base import Extracted, SignContext
from .image_common import decode_for_watermark, draw_watermark, open_image, watermark_mode

if TYPE_CHECKING:
    from ..statement import Statement

EXIF_ID = EXIF_PREFIX
XMP_ID = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_ID = b"http://ns.adobe.com/xmp/extension/\x00"
PS_ID = b"Photoshop 3.0\x00"
SA_ID = b"sign-artifacts\x00"
APP0, APP1, APP11, APP13 = 0xE0, 0xE1, 0xEB, 0xED
SOS, EOI = 0xDA, 0xD9
_NO_LENGTH = {0x01, *range(0xD0, 0xD8)}


@dataclass(frozen=True)
class Segment:
    marker: int
    offset: int
    length_total: int
    payload: bytes

    @property
    def end(self) -> int:
        return self.offset + self.length_total


def parse_header_segments(data: bytes) -> tuple[list[Segment], int]:
    if not data.startswith(b"\xff\xd8"):
        raise UnsupportedInput("not a JPEG file")
    pos = 2
    segs: list[Segment] = []
    n = len(data)
    while True:
        if pos >= n or data[pos] != 0xFF:
            raise UnsupportedInput(f"JPEG: expected marker at offset {pos}")
        start = pos
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            raise UnsupportedInput("JPEG: truncated marker")
        marker = data[pos]
        pos += 1
        if marker == SOS:
            return segs, start
        if marker == EOI:
            raise UnsupportedInput("JPEG: EOI before SOS")
        if marker in _NO_LENGTH:
            segs.append(Segment(marker, start, pos - start, b""))
            continue
        if pos + 2 > n:
            raise UnsupportedInput("JPEG: truncated segment length")
        (length,) = struct.unpack(">H", data[pos : pos + 2])
        if length < 2 or pos + length > n:
            raise UnsupportedInput("JPEG: segment length out of bounds")
        payload = data[pos + 2 : pos + length]
        pos += length
        segs.append(Segment(marker, start, pos - start, payload))


def make_segment(marker: int, payload: bytes) -> bytes:
    if len(payload) > 65533:
        raise UnsupportedInput("JPEG segment payload too large (> 65533 bytes)")
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def _is(seg: Segment, marker: int, prefix: bytes) -> bool:
    return seg.marker == marker and seg.payload.startswith(prefix)


def _insert_after_app0(data: bytes, segs: list[Segment], blob: bytes) -> bytes:
    pos = segs[0].end if segs and segs[0].marker == APP0 else 2
    return data[:pos] + blob + data[pos:]


class JpegHandler:
    format_id: ClassVar[str] = "jpeg"
    canon_id: ClassVar[str] = "jpeg-app11/v1"
    extensions: ClassVar[frozenset[str]] = frozenset({".jpg", ".jpeg", ".jpe", ".jfif"})
    embeds_signature: ClassVar[bool] = True

    def detect(self, data: bytes, path: Path) -> bool:
        return data.startswith(b"\xff\xd8\xff")

    def check_supported(self, data: bytes, path: Path) -> None:
        parse_header_segments(data)
        im = open_image(data)
        if im.mode == "CMYK":
            raise UnsupportedInput("CMYK/YCCK JPEG is not supported; use --sidecar-only")

    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        mode = watermark_mode(ctx)
        if mode is None:
            return data
        d = decode_for_watermark(data)
        im = d.image if d.image.mode in ("RGB", "RGBA") else d.image.convert("RGB")
        im = draw_watermark(im, ctx.notice.image_text, ctx.image, mode, ctx.warnings).convert("RGB")
        kw: dict[str, object] = {}
        if d.icc:
            kw["icc_profile"] = d.icc
        if d.dpi:
            kw["dpi"] = d.dpi
        src_segs, _ = parse_header_segments(data)
        if any(sg.marker in (0xC2, 0xC6, 0xCA, 0xCE) for sg in src_segs):
            kw["progressive"] = True  # QA-16: keep a progressive JPEG progressive
        buf = io.BytesIO()
        try:
            im.save(buf, "JPEG", quality=ctx.image.jpeg_quality, subsampling=0, optimize=True, **kw)
        except OSError:
            # Pillow sizes the optimize buffer at w*h bytes below q95, which is too small for
            # high-entropy 4:4:4 images ("Suspension not allowed here"). Retry unoptimized.
            buf = io.BytesIO()
            im.save(
                buf, "JPEG", quality=ctx.image.jpeg_quality, subsampling=0, optimize=False, **kw
            )
        out = buf.getvalue()
        if len(d.exif):
            segs, _ = parse_header_segments(out)
            try:
                blob = make_segment(APP1, d.exif.tobytes())
            except UnsupportedInput:
                blob = b""
            out = _insert_after_app0(out, segs, blob)
        return out

    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        segs, _ = parse_header_segments(data)
        src_exif = next((s.payload for s in segs if _is(s, APP1, EXIF_ID)), None)
        drop = [
            s
            for s in segs
            if _is(s, APP1, EXIF_ID)
            or _is(s, APP1, XMP_ID)
            or _is(s, APP1, XMP_EXT_ID)
            or _is(s, APP13, PS_ID)
            or _is(s, APP11, SA_ID)
        ]
        for s in sorted(drop, key=lambda s: -s.offset):
            data = data[: s.offset] + data[s.end :]
        segs, _ = parse_header_segments(data)
        exif = sanitize_exif(load_exif(src_exif), ctx)
        xmp = build_xmp_packet(ctx)
        if len(xmp) > 65502:
            raise UnsupportedInput("XMP packet too large for one APP1 segment")
        blob = make_segment(APP1, exif) + make_segment(APP1, XMP_ID + xmp)
        return _insert_after_app0(data, segs, blob)

    def _sa_segments(self, data: bytes) -> list[Segment]:
        segs, _ = parse_header_segments(data)  # UnsupportedInput = corrupt file (QA-08)
        return [s for s in segs if _is(s, APP11, SA_ID)]

    def extract_signature(self, data: bytes, path: Path) -> Extracted | None:
        found = self._sa_segments(data)
        if not found:
            return None
        if len(found) > 1:
            raise MultipleSignatures(f"{len(found)} sign-artifacts APP11 segments")
        s = found[0]
        try:
            token = s.payload[len(SA_ID) :].decode("ascii")
        except UnicodeDecodeError:
            raise MalformedSignature("signature segment is not ASCII") from None
        return Extracted(token=token, span=(s.offset, s.end))

    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes:
        if ext is None or ext.span is None:
            return data
        s, e = ext.span
        return data[:s] + data[e:]

    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes:
        segs, _ = parse_header_segments(data)
        xmp = next(s for s in segs if _is(s, APP1, XMP_ID))
        return (
            data[: xmp.end] + make_segment(APP11, SA_ID + token.encode("ascii")) + data[xmp.end :]
        )

    def strip_signature(self, data: bytes, path: Path) -> bytes:
        for s in sorted(self._sa_segments(data), key=lambda s: -s.offset):
            data = data[: s.offset] + data[s.end :]
        return data

    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]:
        segs, _ = parse_header_segments(data)
        meta: dict[str, object] = {}
        for s in segs:
            if _is(s, APP1, EXIF_ID):
                e = load_exif(s.payload)
                if e is not None:
                    meta["exif"] = {
                        k: str(e.get(t))
                        for k, t in (("Artist", 0x013B), ("Copyright", 0x8298))
                        if e.get(t) is not None
                    }
            elif _is(s, APP1, XMP_ID):
                meta["xmp"] = summarize_xmp(s.payload[len(XMP_ID) :])
        return meta

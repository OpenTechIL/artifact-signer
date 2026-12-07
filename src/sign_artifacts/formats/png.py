"""PNG chunk codec + handler (format=png, canon=png-chunk/v1; ARCHITECTURE §3.2)."""

from __future__ import annotations

import io
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ..errors import MalformedSignature, MultipleSignatures, UnsupportedInput
from ..exif import EXIF_PREFIX, load_exif, sanitize_exif
from ..statement import MAX_TOKEN
from ..xmp import build_xmp_packet, summarize_xmp
from .base import Extracted, SignContext
from .image_common import (
    decode_for_watermark,
    draw_watermark,
    open_image,
    prepare_mode,
    watermark_mode,
)

if TYPE_CHECKING:
    from ..statement import Statement

SIG = b"\x89PNG\r\n\x1a\n"
SA_KEYWORD = "sign-artifacts"
TEXT_TYPES = (b"tEXt", b"zTXt", b"iTXt", b"eXIf")


@dataclass(frozen=True)
class Chunk:
    type: bytes
    data: bytes
    offset: int
    length_total: int

    @property
    def end(self) -> int:
        return self.offset + self.length_total


def parse_chunks(data: bytes) -> list[Chunk]:
    if not data.startswith(SIG):
        raise UnsupportedInput("not a PNG file")
    pos, out = len(SIG), []
    while pos < len(data):
        if pos + 8 > len(data):
            raise UnsupportedInput("truncated PNG chunk header")
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        ctype = data[pos + 4 : pos + 8]
        end = pos + 12 + length
        if length > 0x7FFFFFFF or end > len(data):
            raise UnsupportedInput("PNG chunk length out of bounds")
        body = data[pos + 8 : pos + 8 + length]
        (crc,) = struct.unpack(">I", data[end - 4 : end])
        if zlib.crc32(ctype + body) & 0xFFFFFFFF != crc:
            raise UnsupportedInput(f"PNG CRC error in {ctype!r} chunk")
        out.append(Chunk(ctype, body, pos, 12 + length))
        pos = end
        if ctype == b"IEND":
            break
    if not out or out[0].type != b"IHDR":
        raise UnsupportedInput("PNG must start with IHDR")
    if out[-1].type != b"IEND" or sum(c.type == b"IEND" for c in out) != 1:
        raise UnsupportedInput("PNG must end with exactly one IEND")
    if pos != len(data):
        raise UnsupportedInput("data after PNG IEND")
    return out


def make_chunk(type_: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + type_
        + data
        + struct.pack(">I", zlib.crc32(type_ + data) & 0xFFFFFFFF)
    )


def make_itxt(keyword: str, text: str) -> bytes:
    data = keyword.encode("latin-1") + b"\0" + b"\0\0" + b"\0" + b"\0" + text.encode("utf-8")
    return make_chunk(b"iTXt", data)


MAX_INFLATE = 1 << 20  # security review M-3: cap for decompressed text/XMP (1 MiB)


def bounded_inflate(data: bytes, limit: int = MAX_INFLATE) -> bytes:
    """zlib-decompress at most ``limit`` bytes; raise MalformedSignature beyond that."""
    d = zlib.decompressobj()
    try:
        out = d.decompress(data, limit)
    except zlib.error as e:
        raise MalformedSignature(f"bad zlib data: {e}") from None
    if d.unconsumed_tail or (not d.eof and d.decompress(b"", 1)):
        raise MalformedSignature(f"compressed text expands beyond {limit} bytes")
    return out


def parse_itxt(data: bytes, *, decompress: bool = True) -> tuple[str, int, str]:
    """→ (keyword, compression_flag, text). Decompression is bounded (M-3)."""
    try:
        kw, rest = data.split(b"\0", 1)
        flag, _method = rest[0], rest[1]
        rest = rest[2:]
        _lang, rest = rest.split(b"\0", 1)
        _trans, text = rest.split(b"\0", 1)
    except (ValueError, IndexError):
        raise MalformedSignature("malformed iTXt chunk") from None
    if flag:
        if not decompress:
            return kw.decode("latin-1"), flag, ""
        try:
            return kw.decode("latin-1"), flag, bounded_inflate(text).decode("utf-8", "replace")
        except MalformedSignature:
            return kw.decode("latin-1"), flag, ""
    return kw.decode("latin-1"), flag, text.decode("utf-8", errors="replace")


def _rebuild(
    chunks: list[Chunk], insert_before: dict[int, bytes] | None = None, drop: set[int] | None = None
) -> bytes:
    out = [SIG]
    for i, c in enumerate(chunks):
        if insert_before and i in insert_before:
            out.append(insert_before[i])
        if drop and i in drop:
            continue
        out.append(make_chunk(c.type, c.data))
    return b"".join(out)


class PngHandler:
    format_id: ClassVar[str] = "png"
    canon_id: ClassVar[str] = "png-chunk/v1"
    extensions: ClassVar[frozenset[str]] = frozenset({".png"})
    embeds_signature: ClassVar[bool] = True

    def detect(self, data: bytes, path: Path) -> bool:
        return data.startswith(SIG)

    def check_supported(self, data: bytes, path: Path) -> None:
        chunks = parse_chunks(data)
        if any(c.type == b"acTL" for c in chunks):
            raise UnsupportedInput("animated PNG (APNG) is not supported; use --sidecar-only")
        open_image(data)

    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        mode = watermark_mode(ctx)
        if mode is None:
            return data
        d = decode_for_watermark(data)
        ihdr = parse_chunks(data)[0].data
        if len(ihdr) >= 9 and ihdr[8] == 16 and not d.image.mode.startswith("I"):
            # QA-06: Pillow decodes 16-bit RGB(A) PNGs as 8-bit without telling anyone.
            ctx.warnings.append(
                f"{ctx.source_name}: 16-bit-per-channel PNG reduced to 8-bit by the watermark "
                "re-encode (use --watermark none to keep the original pixels)"
            )
        im = prepare_mode(d.image, ctx, allow_alpha=True)
        im = draw_watermark(im, ctx.notice.image_text, ctx.image, mode, ctx.warnings)
        buf = io.BytesIO()
        kw: dict[str, object] = {}
        if d.icc:
            kw["icc_profile"] = d.icc
        if d.dpi:
            kw["dpi"] = d.dpi
        im.save(buf, "PNG", **kw)
        out = buf.getvalue()
        if len(d.exif):
            # Carry the (orientation-fixed) source EXIF to the metadata step.
            chunks = parse_chunks(out)
            idat = next(i for i, c in enumerate(chunks) if c.type == b"IDAT")
            raw = d.exif.tobytes().removeprefix(EXIF_PREFIX)
            out = _rebuild(chunks, {idat: make_chunk(b"eXIf", raw)})
        return out

    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        chunks = parse_chunks(data)
        src_exif = next((c.data for c in chunks if c.type == b"eXIf"), None)
        kept = [c for c in chunks if c.type not in TEXT_TYPES]
        exif = sanitize_exif(load_exif(src_exif), ctx)
        meta = b"".join(
            [
                make_chunk(b"eXIf", exif.removeprefix(EXIF_PREFIX)),
                make_itxt("Author", ctx.identity.name),
                make_itxt("Copyright", ctx.notice.notice),
                make_itxt("Disclaimer", ctx.notice.extended),
                make_itxt("XML:com.adobe.xmp", build_xmp_packet(ctx).decode("utf-8")),
            ]
        )
        idat = next((i for i, c in enumerate(kept) if c.type == b"IDAT"), None)
        if idat is None:
            raise UnsupportedInput("PNG has no IDAT chunk")
        return _rebuild(kept, {idat: meta})

    def _sa_chunks(self, data: bytes) -> list[Chunk]:
        chunks = parse_chunks(data)  # UnsupportedInput = corrupt file (verify decides, QA-08)
        out = []
        for c in chunks:
            if c.type == b"iTXt" and c.data.startswith(SA_KEYWORD.encode() + b"\0"):
                out.append(c)
        return out

    def extract_signature(self, data: bytes, path: Path) -> Extracted | None:
        found = self._sa_chunks(data)
        if not found:
            return None
        if len(found) > 1:
            raise MultipleSignatures(f"{len(found)} sign-artifacts iTXt chunks")
        c = found[0]
        if len(c.data) > MAX_TOKEN + 64:
            raise MalformedSignature("signature chunk too large")
        _kw, flag, text = parse_itxt(c.data, decompress=False)  # never inflate (M-3)
        if flag != 0:
            raise MalformedSignature("signature iTXt chunk must be uncompressed")
        if not text.isascii():
            raise MalformedSignature("signature token is not ASCII")
        return Extracted(token=text, span=(c.offset, c.end))

    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes:
        if ext is None or ext.span is None:
            return data
        s, e = ext.span
        return data[:s] + data[e:]

    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes:
        chunks = parse_chunks(data)
        iend = chunks[-1].offset
        return data[:iend] + make_itxt(SA_KEYWORD, token) + data[iend:]

    def strip_signature(self, data: bytes, path: Path) -> bytes:
        for c in sorted(self._sa_chunks(data), key=lambda c: -c.offset):
            data = data[: c.offset] + data[c.end :]
        return data

    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]:
        chunks = parse_chunks(data)
        texts: dict[str, str] = {}
        meta: dict[str, object] = {}
        for c in chunks:
            if c.type == b"iTXt":
                kw, _, text = parse_itxt(c.data)
                if kw == "XML:com.adobe.xmp":
                    meta["xmp"] = summarize_xmp(text.encode())
                elif kw != SA_KEYWORD:
                    texts[kw] = text
            elif c.type == b"tEXt":
                kw_b, _, val = c.data.partition(b"\0")
                texts[kw_b.decode("latin-1")] = val.decode("latin-1")
            elif c.type == b"eXIf":
                e = load_exif(c.data)
                if e is not None:
                    meta["exif"] = {
                        k: str(e.get(t))
                        for k, t in (("Artist", 0x013B), ("Copyright", 0x8298))
                        if e.get(t) is not None
                    }
        meta["text_chunks"] = texts
        return meta

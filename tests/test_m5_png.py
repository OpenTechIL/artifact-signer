"""M5: PNG handler, watermark, EXIF sanitization, XMP."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from PIL import Image

from sign_artifacts.errors import UnsupportedInput
from sign_artifacts.exif import ascii_fold
from sign_artifacts.formats.png import PngHandler, make_itxt, parse_chunks, parse_itxt
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn
from .imgutil import diff_bbox, load

H = PngHandler()
P = Path("x.png")


def _itxt(data: bytes) -> dict[str, str]:
    out = {}
    for c in parse_chunks(data):
        if c.type == b"iTXt":
            kw, _, text = parse_itxt(c.data)
            out[kw] = text
    return out


@pytest.mark.parametrize("mode", ["RGB", "RGBA", "P", "L"])
def test_roundtrip_modes(mode: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_png(mode)
    res = do_sign(src, "x.png")
    assert res.output is not None
    assert do_verify(res.output, "x.png").status is Status.VALID
    out = load(res.output)
    assert out.size == (640, 480)
    assert out.mode == ("RGB" if mode == "RGB" else "RGBA")


def test_notice_region_and_lossless_elsewhere(do_sign: SignFn) -> None:
    src = fx.make_png("RGB")
    res = do_sign(src, "x.png")
    assert res.output is not None
    bbox = diff_bbox(src, res.output)
    assert bbox is not None, "watermark must change pixels"
    x0, y0, x1, y1 = bbox
    assert x0 > 640 // 3 and y0 > 480 * 2 // 3, f"diff outside bottom-right corner: {bbox}"
    assert x1 <= 640 and y1 <= 480


def test_positions(do_sign: SignFn, config: object) -> None:
    from dataclasses import replace

    src = fx.make_png("RGB")
    cfg = replace(config, image=replace(config.image, position="top-left"))  # type: ignore[attr-defined]
    res = do_sign(src, "x.png", config=cfg)
    assert res.output is not None
    bbox = diff_bbox(src, res.output)
    assert bbox is not None and bbox[2] < 640 * 2 // 3 and bbox[3] < 480 // 3


def test_metadata_and_privacy(do_sign: SignFn) -> None:
    src = fx.make_png("RGB", icc=True)
    res = do_sign(src, "x.png")
    out = res.output
    assert out is not None
    t = _itxt(out)
    assert t["Author"] == "Test Author"
    assert t["Copyright"] == "© 2026 Test Author. All rights reserved."
    assert t["Disclaimer"].startswith("© 2026 Test Author. All rights reserved. No part of")
    xmp = t["XML:com.adobe.xmp"]
    for frag in (
        "<dc:creator><rdf:Seq><rdf:li>Test Author</rdf:li>",
        "xmpRights:Marked>True<",
        "author@example.invalid",
        "<sa:KeyId>ed25519:",
    ):
        assert frag in xmp
    assert "CiTelWork" not in xmp
    # source text chunks dropped
    assert b"/Users/someone/private/path" not in out and b"source text chunk" not in out
    # EXIF sanitized
    for needle in (
        fx.GPS_MARK,
        fx.SERIAL.encode(),
        fx.LENS_SERIAL.encode(),
        fx.OWNER.encode(),
        fx.MAKERNOTE,
        fx.HOST.encode(),
        fx.THUMB_MARK,
        b"000-000-0000",
    ):
        assert needle not in out, needle
    ex = load(out).getexif()
    assert ex[0x013B] == "Test Author"
    assert ex[0x8298] == "(c) 2026 Test Author. All rights reserved."
    assert not ex.get_ifd(0x8825) and 0x8825 not in ex
    assert not ex.get_ifd(0x8769).get(0xA431)
    assert ex.get(0x010F) == "TestMake"  # ordinary tags kept
    assert any("GPS" in w for w in res.warnings)
    assert load(out).info.get("icc_profile") == load(src).info.get("icc_profile")


def test_keep_exif(do_sign: SignFn) -> None:
    res = do_sign(fx.make_png("RGB"), "x.png", keep_exif=True)
    assert res.output is not None
    ex = load(res.output).getexif()
    assert ex.get_ifd(0x8825).get(1) == "N"
    assert ex.get_ifd(0x8769).get(0xA431) == fx.SERIAL
    assert fx.THUMB_MARK not in res.output  # thumbnail is always dropped


def test_include_phone(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(fx.make_png("RGB"), "x.png", include_phone=True)
    assert res.output is not None
    assert "<Iptc4xmpCore:CiTelWork>000-000-0000<" in _itxt(res.output)["XML:com.adobe.xmp"]
    assert res.statement.signer.get("phone") == "000-000-0000"
    assert do_verify(res.output, "x.png").status is Status.VALID


def test_no_watermark_keeps_pixels(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_png("RGB")
    res = do_sign(src, "x.png", watermark="none")
    assert res.output is not None
    assert diff_bbox(src, res.output) is None
    assert _itxt(res.output)["Author"] == "Test Author"
    assert do_verify(res.output, "x.png").status is Status.VALID


def test_automatic_resign(do_sign: SignFn, do_verify: VerifyFn) -> None:
    first = do_sign(fx.make_png("RGB"), "x.png").output
    assert first is not None
    res = do_sign(first, "x.png", license="CC-BY-4.0")
    assert res.output is not None and res.resigned
    assert res.previous is not None and res.previous.status is Status.VALID
    assert diff_bbox(first, res.output) is None  # no second watermark
    assert sum(1 for c in parse_chunks(res.output) if c.data.startswith(b"sign-artifacts\0")) == 1
    assert "CC BY 4.0" in _itxt(res.output)["Copyright"]
    assert do_verify(res.output, "x.png").status is Status.VALID


def test_detached(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(fx.make_png("RGB"), "x.png", detached=True)
    assert res.output is not None and res.sidecar is not None
    assert H.extract_signature(res.output, P) is None
    assert do_verify(res.output, "x.png", res.sidecar).status is Status.VALID
    assert do_verify(res.output, "x.png").status is Status.UNSIGNED


def test_apng_rejected(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput, match="APNG"):
        do_sign(fx.make_apng(), "a.png")


def test_corrupt_rejected(do_sign: SignFn) -> None:
    src = fx.make_png("RGB", with_text_chunks=False, with_exif_gps=False)
    with pytest.raises(UnsupportedInput, match="CRC"):
        do_sign(fx.flip_byte(src, 40), "x.png")
    with pytest.raises(UnsupportedInput):
        do_sign(src + b"trailing", "x.png")


def test_16bit_grayscale(do_sign: SignFn, do_verify: VerifyFn) -> None:
    im = Image.new("I;16", (200, 100), 30000)
    buf = io.BytesIO()
    im.save(buf, "PNG")
    res = do_sign(buf.getvalue(), "g.png")
    assert res.output is not None and any("8-bit" in w for w in res.warnings)
    assert do_verify(res.output, "g.png").status is Status.VALID


def test_too_small(do_sign: SignFn) -> None:
    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "PNG")
    with pytest.raises(UnsupportedInput, match="too small"):
        do_sign(buf.getvalue(), "t.png")


# --- tamper matrix -------------------------------------------------------------------------


@pytest.fixture
def signed(do_sign: SignFn) -> bytes:
    out = do_sign(fx.make_png("RGB"), "x.png").output
    assert out is not None
    return out


def test_tamper_idat(signed: bytes, do_verify: VerifyFn) -> None:
    import struct
    import zlib

    chunks = parse_chunks(signed)
    idat = next(c for c in chunks if c.type == b"IDAT")
    data = bytearray(idat.data)
    data[len(data) // 2] ^= 0x01
    new = (
        struct.pack(">I", len(data))
        + b"IDAT"
        + bytes(data)
        + struct.pack(">I", zlib.crc32(b"IDAT" + bytes(data)) & 0xFFFFFFFF)
    )
    tampered = signed[: idat.offset] + new + signed[idat.end :]
    r = do_verify(tampered, "x.png")
    assert r.status is Status.INVALID and r.reason is Reason.HASH_MISMATCH


def test_tamper_raw_byte_breaks_crc(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(fx.flip_byte(signed, len(signed) // 2), "x.png")
    assert r.status is Status.INVALID


def test_tamper_metadata(signed: bytes, do_verify: VerifyFn) -> None:
    chunks = parse_chunks(signed)
    c = next(c for c in chunks if c.type == b"iTXt" and c.data.startswith(b"Author\0"))
    tampered = signed[: c.offset] + make_itxt("Author", "Evil Person") + signed[c.end :]
    assert do_verify(tampered, "x.png").reason is Reason.HASH_MISMATCH


def _sa(signed: bytes) -> tuple[int, int, str]:
    ext = H.extract_signature(signed, P)
    assert ext is not None and ext.span is not None
    return ext.span[0], ext.span[1], ext.token


def test_tamper_token(signed: bytes, do_verify: VerifyFn) -> None:
    s, e, tok = _sa(signed)
    i = 30
    bad = tok[:i] + ("A" if tok[i] != "A" else "B") + tok[i + 1 :]
    r = do_verify(signed[:s] + make_itxt("sign-artifacts", bad) + signed[e:], "x.png")
    assert r.status is Status.INVALID and r.reason in (Reason.BAD_SIGNATURE, Reason.MALFORMED)


def test_remove_and_duplicate_container(signed: bytes, do_verify: VerifyFn) -> None:
    s, e, _ = _sa(signed)
    assert do_verify(signed[:s] + signed[e:], "x.png").status is Status.UNSIGNED
    dup = signed[:e] + signed[s:e] + signed[e:]
    assert do_verify(dup, "x.png").reason is Reason.MULTIPLE_SIGNATURES


def test_compressed_container_rejected(signed: bytes, do_verify: VerifyFn) -> None:
    import struct
    import zlib

    s, e, tok = _sa(signed)
    data = b"sign-artifacts\0\x01\x00\0\0" + zlib.compress(tok.encode())
    chunk = (
        struct.pack(">I", len(data))
        + b"iTXt"
        + data
        + struct.pack(">I", zlib.crc32(b"iTXt" + data) & 0xFFFFFFFF)
    )
    assert do_verify(signed[:s] + chunk + signed[e:], "x.png").reason is Reason.MALFORMED


def test_unknown_key_and_reencode(signed: bytes, do_verify: VerifyFn, other_signer: object) -> None:
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(signed, "x.png", trust_store=ts)
    assert r.status is Status.UNKNOWN_KEY and r.embedded_key_consistent
    buf = io.BytesIO()
    load(signed).save(buf, "PNG")  # what a website would do
    assert do_verify(buf.getvalue(), "x.png").status is not Status.VALID


def test_format_mismatch(signed: bytes, do_verify: VerifyFn, do_sign: SignFn) -> None:
    # A text-format token placed in a PNG container must not verify.
    txt = do_sign(b"hello\n", "a.txt").output
    assert txt is not None
    from sign_artifacts.formats.text import TextHandler

    ext = TextHandler().extract_signature(txt, Path("a.txt"))
    assert ext is not None
    s, e, _ = _sa(signed)
    r = do_verify(signed[:s] + make_itxt("sign-artifacts", ext.token) + signed[e:], "x.png")
    assert r.reason is Reason.FORMAT_MISMATCH


def test_ascii_fold() -> None:
    assert ascii_fold("© 2024–2026 Zoë “Q”") == '(c) 2024-2026 Zoe "Q"'
    assert ascii_fold("שלום Name") == " Name"

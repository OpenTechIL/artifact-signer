"""M6: JPEG handler."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from sign_artifacts.errors import UnsupportedInput
from sign_artifacts.formats.jpeg import (
    APP11,
    SA_ID,
    XMP_ID,
    JpegHandler,
    make_segment,
    parse_header_segments,
)
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn
from .imgutil import diff_bbox, load

H = JpegHandler()
P = Path("x.jpg")


def _xmp(data: bytes) -> str:
    segs, _ = parse_header_segments(data)
    s = next(s for s in segs if s.marker == 0xE1 and s.payload.startswith(XMP_ID))
    return s.payload[len(XMP_ID) :].decode()


def test_roundtrip_and_metadata(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_jpeg()
    res = do_sign(src, "x.jpg")
    out = res.output
    assert out is not None
    assert do_verify(out, "x.jpg").status is Status.VALID
    im = load(out)
    assert im.size == (640, 480) and im.mode == "RGB"
    assert im.info.get("icc_profile") == load(src).info.get("icc_profile")
    ex = im.getexif()
    assert ex[0x013B] == "Test Author" and ex[0x8298].startswith("(c) 2026 Test Author")
    assert 0x8825 not in ex
    for needle in (
        fx.GPS_MARK,
        fx.SERIAL.encode(),
        fx.MAKERNOTE,
        fx.THUMB_MARK,
        fx.HOST.encode(),
        b"000-000-0000",
    ):
        assert needle not in out
    x = _xmp(out)
    assert '<dc:rights><rdf:Alt><rdf:li xml:lang="x-default">© 2026 Test Author.' in x
    assert any("GPS" in w for w in res.warnings)
    # layout: SOI, APP0, APP1 Exif, APP1 XMP, APP11 signature
    segs, _ = parse_header_segments(out)
    assert [s.marker for s in segs[:4]] == [0xE0, 0xE1, 0xE1, APP11]
    bbox = diff_bbox(src, out)
    assert bbox is not None


def test_orientation_applied(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_jpeg(orientation=6)
    res = do_sign(src, "o.jpg")
    assert res.output is not None
    im = load(res.output)
    assert im.size == (480, 640)  # rotated to display orientation
    assert im.getexif().get(0x0112) == 1
    assert do_verify(res.output, "o.jpg").status is Status.VALID


def test_no_watermark_does_not_reencode(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_jpeg()
    res = do_sign(src, "x.jpg", watermark="none")
    assert res.output is not None
    _, sos_src = parse_header_segments(src)
    _, sos_out = parse_header_segments(res.output)
    assert src[sos_src:] == res.output[sos_out:]
    assert do_verify(res.output, "x.jpg").status is Status.VALID


def test_cmyk_rejected(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput, match="CMYK"):
        do_sign(fx.make_jpeg(cmyk=True), "c.jpg")


def test_corrupt_rejected(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput):
        do_sign(b"\xff\xd8\xff\xe0\xff\xff", "c.jpg")
    with pytest.raises(UnsupportedInput):
        do_sign(b"\xff\xd8\xff\xd9", "c.jpg")


def test_options(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(fx.make_jpeg(), "x.jpg", include_phone=True, keep_exif=True, jpeg_quality=80)
    assert res.output is not None
    assert "CiTelWork>000-000-0000<" in _xmp(res.output)
    ex = load(res.output).getexif()
    assert ex.get_ifd(0x8825).get(1) == "N"
    assert do_verify(res.output, "x.jpg").status is Status.VALID
    again = do_sign(res.output, "x.jpg")  # automatic re-sign (FR-15)
    assert again.output is not None and again.resigned
    _, a = parse_header_segments(res.output)
    _, b = parse_header_segments(again.output)
    assert res.output[a:] == again.output[b:]  # resign does not re-encode
    assert "CiTelWork" not in _xmp(again.output)
    assert do_verify(again.output, "x.jpg").status is Status.VALID
    det = do_sign(fx.make_jpeg(), "x.jpg", detached=True)
    assert det.output is not None and det.sidecar is not None
    assert do_verify(det.output, "x.jpg", det.sidecar).status is Status.VALID


@pytest.fixture
def signed(do_sign: SignFn) -> bytes:
    out = do_sign(fx.make_jpeg(), "x.jpg").output
    assert out is not None
    return out


def _span(data: bytes) -> tuple[int, int, str]:
    ext = H.extract_signature(data, P)
    assert ext is not None and ext.span is not None
    return ext.span[0], ext.span[1], ext.token


def test_tamper_scan_data(signed: bytes, do_verify: VerifyFn) -> None:
    _, sos = parse_header_segments(signed)
    r = do_verify(fx.flip_byte(signed, sos + (len(signed) - sos) // 2), "x.jpg")
    assert r.status is Status.INVALID and r.reason is Reason.HASH_MISMATCH


def test_tamper_exif(signed: bytes, do_verify: VerifyFn) -> None:
    i = signed.index(b"Test Author")
    r = do_verify(signed[:i] + b"Evil" + signed[i + 4 :], "x.jpg")
    assert r.reason is Reason.HASH_MISMATCH


def test_tamper_token(signed: bytes, do_verify: VerifyFn) -> None:
    s, e, tok = _span(signed)
    bad = tok[:40] + ("A" if tok[40] != "A" else "B") + tok[41:]
    seg = make_segment(APP11, SA_ID + bad.encode())
    r = do_verify(signed[:s] + seg + signed[e:], "x.jpg")
    assert r.status is Status.INVALID and r.reason in (Reason.BAD_SIGNATURE, Reason.MALFORMED)


def test_remove_duplicate(signed: bytes, do_verify: VerifyFn) -> None:
    s, e, _ = _span(signed)
    assert do_verify(signed[:s] + signed[e:], "x.jpg").status is Status.UNSIGNED
    assert (
        do_verify(signed[:e] + signed[s:e] + signed[e:], "x.jpg").reason
        is Reason.MULTIPLE_SIGNATURES
    )


def test_reencode_and_strip_never_valid(signed: bytes, do_verify: VerifyFn) -> None:
    buf = io.BytesIO()
    load(signed).save(buf, "JPEG", quality=85)
    assert do_verify(buf.getvalue(), "x.jpg").status is not Status.VALID
    _segs, sos = parse_header_segments(signed)
    stripped = b"\xff\xd8" + signed[sos:]
    assert do_verify(stripped, "x.jpg").status is Status.UNSIGNED


def test_unknown_key(signed: bytes, do_verify: VerifyFn, other_signer: object) -> None:
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(signed, "x.jpg", trust_store=ts)
    assert r.status is Status.UNKNOWN_KEY and r.embedded_key_consistent is True


def test_segment_codec_bounds() -> None:
    with pytest.raises(UnsupportedInput):
        make_segment(0xE1, b"x" * 70000)
    with pytest.raises(UnsupportedInput):
        parse_header_segments(b"\xff\xd8\xff\xe1\xff\xff\x00")
    segs, sos = parse_header_segments(fx.make_jpeg())
    assert segs[0].marker == 0xE0 and sos > 0


def test_high_entropy_below_q95(do_sign: SignFn, do_verify: VerifyFn) -> None:
    # Regression: Pillow's optimize buffer is too small for noisy 4:4:4 images at q<95.
    res = do_sign(fx.make_jpeg(), "x.jpg", jpeg_quality=90)
    assert res.output is not None
    assert do_verify(res.output, "x.jpg").status is Status.VALID

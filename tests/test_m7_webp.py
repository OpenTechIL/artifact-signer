"""M7: WebP — notice + metadata embedded, signature always in a .sig sidecar."""

from __future__ import annotations

from pathlib import Path

import pytest

from sign_artifacts.errors import UnsupportedInput
from sign_artifacts.formats.webp import _riff_chunks
from sign_artifacts.pipeline import sign_path
from sign_artifacts.verify import Reason, Status, verify_file

from . import fixtures as fx
from .conftest import SignFn, VerifyFn
from .imgutil import diff_bbox, load


@pytest.mark.parametrize("lossless", [True, False])
def test_roundtrip(lossless: bool, do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_webp(lossless=lossless)
    res = do_sign(src, "w.webp")
    assert res.output is not None and res.sidecar is not None
    assert res.statement.canon == "detached/v1" and res.statement.format == "webp"
    r = do_verify(res.output, "w.webp", res.sidecar)
    assert r.status is Status.VALID and r.container == "sidecar"
    assert do_verify(res.output, "w.webp").status is Status.UNSIGNED
    chunks = dict(_riff_chunks(res.output))
    assert (b"VP8L" in chunks) is lossless
    # U-1 resolved: Pillow writes the XMP chunk for WebP.
    assert b"XMP " in chunks and b"<sa:KeyId>ed25519:" in chunks[b"XMP "]
    im = load(res.output)
    assert im.size == (320, 240)
    ex = im.getexif()
    assert ex[0x013B] == "Test Author" and 0x8825 not in ex
    for needle in (fx.GPS_MARK, fx.SERIAL.encode(), fx.THUMB_MARK, b"000-000-0000"):
        assert needle not in res.output
    if lossless:
        assert diff_bbox(src, res.output) is not None


def test_tamper_keep_sig(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(fx.make_webp(), "w.webp")
    assert res.output is not None and res.sidecar is not None
    r = do_verify(fx.flip_byte(res.output, len(res.output) - 10), "w.webp", res.sidecar)
    assert r.status is Status.INVALID and r.reason is Reason.HASH_MISMATCH


def test_animated_rejected(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput, match="animated"):
        do_sign(fx.make_webp(animated=True), "a.webp")


def test_automatic_resign(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(fx.make_webp(), "w.webp")
    assert res.output is not None and res.sidecar is not None
    # Detached WebP: re-sign is detected from the XMP marker; the old .sig gives the old status.
    again = do_sign(res.output, "w.webp", include_phone=True)
    assert again.output is not None and again.sidecar is not None and again.resigned
    assert diff_bbox(res.output, again.output) is None  # lossless, no second watermark
    assert b"000-000-0000" in dict(_riff_chunks(again.output))[b"XMP "]
    assert do_verify(again.output, "w.webp", again.sidecar).status is Status.VALID


def test_files_on_disk(tmp_path: Path, config: object, signer: object, trust: object) -> None:
    src = tmp_path / "art.webp"
    src.write_bytes(fx.make_webp())
    r = sign_path(src, config=config, signer=signer)  # type: ignore[arg-type]
    assert r.output == tmp_path / "art.signed.webp"
    assert r.sidecar == tmp_path / "art.signed.webp.sig"
    assert r.sidecar.read_bytes().startswith(b"-----BEGIN SIGN-ARTIFACTS SIGNATURE-----\n")
    res = verify_file(r.output, trust=trust)  # type: ignore[arg-type]
    assert res.status is Status.VALID
    moved = tmp_path / "elsewhere.sig"
    r.sidecar.rename(moved)
    assert verify_file(r.output, trust=trust).status is Status.UNSIGNED  # type: ignore[arg-type]
    assert (
        verify_file(
            r.output,
            trust=trust,  # type: ignore[arg-type]
            sig_path=moved,
        ).status
        is Status.VALID
    )

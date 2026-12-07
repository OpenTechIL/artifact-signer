"""QA acceptance tests (v0.1 black-box acceptance run; QA-nn ids are historical).

Passing tests guard behaviour verified during acceptance. Tests marked
``xfail(strict=True)`` reproduce open bugs (QA-nn ids from the report). When a bug is fixed
the test starts passing, strict xfail turns that into a failure, and the marker must be removed.
"""

from __future__ import annotations

import io
import json
import struct
import zlib
from pathlib import Path

import pytest
from click.testing import CliRunner
from PIL import Image

from sign_artifacts.cli import cli
from sign_artifacts.config import Config, IdentityConfig
from sign_artifacts.verify import Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn

HEBREW = "שלום עולם\nזוהי שורה בעברית עם ניקוד: בְּרֵאשִׁית\nmixed English ועברית 123\n"


def _setup(tmp_path: Path) -> CliRunner:
    r = CliRunner()
    res = r.invoke(cli, ["init", "--name", "Test Author", "--email", "author@example.invalid"])
    assert res.exit_code == 0, res.output
    assert r.invoke(cli, ["keygen", "--no-passphrase"]).exit_code == 0
    return r


def _png16_rgb(w: int = 64, h: int = 48) -> bytes:
    raw = b"".join(
        b"\0"
        + b"".join(struct.pack(">HHH", (x * 1000) % 65536, (y * 1000) % 65536, 7) for x in range(w))
        for y in range(h)
    )

    def chunk(t: bytes, d: bytes) -> bytes:
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))

    ihdr = struct.pack(">IIBBBBB", w, h, 16, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


# --- verified behaviour (regression guards) -----------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        HEBREW.encode(),
        HEBREW.replace("\n", "\r\n").encode(),
        b"\xef\xbb\xbf" + HEBREW.encode(),
        b"",
        b"no trailing newline",
        b"a\r\nb\nc\rd\r\n",
    ],
    ids=["hebrew-lf", "hebrew-crlf", "hebrew-bom", "empty", "no-eol", "mixed-eol"],
)
def test_text_original_bytes_contiguous(raw: bytes, do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(raw, "doc.txt")
    assert res.output is not None
    body = raw.removeprefix(b"\xef\xbb\xbf")
    assert body in res.output  # original content preserved byte-for-byte
    if raw.startswith(b"\xef\xbb\xbf"):
        assert res.output.startswith(b"\xef\xbb\xbf")
    assert do_verify(res.output, "doc.txt").status is Status.VALID


def test_hebrew_eol_conversion_still_valid(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(HEBREW.encode(), "he.md").output
    assert out is not None
    assert do_verify(out.replace(b"\n", b"\r\n"), "he.md").status is Status.VALID
    tampered = out.replace("עולם".encode(), "עולמ".encode())
    assert do_verify(tampered, "he.md").status is Status.INVALID


@pytest.mark.parametrize("mode", ["RGBA", "P", "L"])
def test_png_modes_pixels_outside_notice_unchanged(
    mode: str, do_sign: SignFn, do_verify: VerifyFn
) -> None:
    src = fx.make_png(mode, with_exif_gps=False)
    out = do_sign(src, "a.png").output
    assert out is not None
    a = Image.open(io.BytesIO(src)).convert("RGBA")
    b = Image.open(io.BytesIO(out)).convert("RGBA")
    assert a.size == b.size
    from PIL import ImageChops

    bbox = ImageChops.difference(a.convert("RGB"), b.convert("RGB")).getbbox()
    assert bbox is not None  # a notice was drawn
    w, h = a.size
    assert bbox[0] > w // 2 and bbox[1] > h * 3 // 4  # only in the bottom-right corner
    assert do_verify(out, "a.png").status is Status.VALID


def test_jpeg_orientation_gps_and_keep_exif(do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = fx.make_jpeg(orientation=6, with_exif_gps=True)
    res = do_sign(src, "p.jpg")
    assert res.output is not None
    im = Image.open(io.BytesIO(res.output))
    assert im.size == (480, 640)  # orientation applied
    assert im.getexif().get(0x0112) == 1
    assert fx.GPS_MARK not in res.output and fx.SERIAL.encode() not in res.output
    assert any("GPS" in w for w in res.warnings)
    kept = do_sign(src, "p.jpg", keep_exif=True).output
    assert kept is not None and fx.GPS_MARK in kept and fx.SERIAL.encode() in kept
    assert do_verify(kept, "p.jpg").status is Status.VALID


def test_cli_exit_codes_multi_file_severity(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    good = tmp_path / "a.txt"
    good.write_bytes(b"hello\n")
    plain = tmp_path / "plain.txt"
    plain.write_bytes(b"plain\n")
    assert r.invoke(cli, ["sign", str(good)]).exit_code == 0
    signed = tmp_path / "a.signed.txt"
    bad = tmp_path / "bad.signed.txt"
    bad.write_bytes(signed.read_bytes().replace(b"hello", b"jello"))
    assert r.invoke(cli, ["verify", str(signed)]).exit_code == 0
    assert r.invoke(cli, ["verify", str(plain)]).exit_code == 3
    assert r.invoke(cli, ["verify", str(signed), str(plain), str(bad)]).exit_code == 1


# --- open bugs ----------------------------------------------------------------------------


# QA-01 / security review M-2: fixed (revocation is sticky).
def test_trust_add_does_not_unrevoke(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    assert r.invoke(cli, ["sign", str(f)]).exit_code == 0
    old_pub = tmp_path / "old.pub"
    assert r.invoke(cli, ["pubkey", "-o", str(old_pub)]).exit_code == 0
    keys = json.loads(r.invoke(cli, ["--json", "key", "list"]).output)
    kid = keys[0]["key_id"]
    assert r.invoke(cli, ["key", "revoke", kid, "--reason", "test"]).exit_code == 0
    signed = tmp_path / "a.signed.txt"
    assert r.invoke(cli, ["verify", str(signed)]).exit_code == 1  # KEY_REVOKED
    # A verifier re-imports the old (pre-revocation) public key file.
    assert r.invoke(cli, ["trust", "add", str(old_pub)]).exit_code == 0
    assert r.invoke(cli, ["verify", str(signed)]).exit_code == 1  # must stay revoked


# QA-02: encrypted PDF + --sidecar-only crashes -- fixed; now a regression test.
def test_encrypted_pdf_sidecar_only(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    p = tmp_path / "enc.pdf"
    p.write_bytes(fx.make_pdf(2, encrypted=True))
    res = r.invoke(cli, ["sign", str(p), "--sidecar-only"])
    assert res.exit_code == 0, res.output
    assert r.invoke(cli, ["verify", str(p)]).exit_code == 0


# QA-03: verify/inspect crash on encrypted PDF (exit 1) -- fixed; now a regression test.
def test_verify_encrypted_pdf_is_clean_error(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    p = tmp_path / "enc.pdf"
    p.write_bytes(fx.make_pdf(2, encrypted=True))
    res = r.invoke(cli, ["verify", str(p)])
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert res.exit_code in (3, 5)
    res = r.invoke(cli, ["inspect", str(p)])
    assert res.exception is None or isinstance(res.exception, SystemExit)


# QA-04: -q/--json only accepted before the subcommand -- fixed; now a regression test.
@pytest.mark.parametrize(
    "args",
    [["verify", "-q"], ["verify", "--json"], ["inspect", "--json"], ["sign", "--json"]],
)
def test_output_flags_after_subcommand(tmp_path: Path, args: list[str]) -> None:
    r = _setup(tmp_path)
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    if args[0] != "sign":
        assert r.invoke(cli, ["sign", str(f)]).exit_code == 0
        f = tmp_path / "a.signed.txt"
    res = r.invoke(cli, [*args, str(f)])
    assert res.exit_code == 0, res.output


# QA-05: INVALID result reports a pinned key as untrusted -- fixed; now a regression test.
def test_invalid_result_reports_key_trust(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(b"hello\n", "a.txt").output
    assert out is not None
    r = do_verify(out.replace(b"hello", b"jello"), "a.txt")
    assert r.status is Status.INVALID
    assert r.to_json()["key_trusted"] is True


# QA-06: 16-bit RGB PNG downgraded to 8-bit silently -- fixed; now a regression test.
def test_png16_rgb_warns(do_sign: SignFn) -> None:
    # 400x300: the original 64x48 is too small for any readable notice (UnsupportedInput,
    # ARCHITECTURE §3.6 step 5), which hid the warning under test.
    res = do_sign(_png16_rgb(400, 300), "deep.png")
    assert any("16" in w or "8-bit" in w for w in res.warnings)


# QA-07: non-Latin name erased from EXIF without warning -- fixed; now a regression test.
def test_hebrew_name_exif(signer: object, fixed_now: object, do_sign: SignFn) -> None:
    cfg = Config(identity=IdentityConfig(name="יהודה טסט", email="h@example.invalid"))
    res = do_sign(fx.make_png("RGB", with_exif_gps=False), "a.png", config=cfg)
    assert res.output is not None
    artist = Image.open(io.BytesIO(res.output)).getexif().get(0x013B)
    assert (artist and artist.strip()) or any("EXIF" in w for w in res.warnings)


# QA-08: corrupt unsigned input reported INVALID, not error -- fixed; now a regression test.
def test_corrupt_unsigned_input_is_error(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    p = tmp_path / "broken.png"
    p.write_bytes(fx.make_png()[:500])
    assert r.invoke(cli, ["verify", str(p)]).exit_code == 5


# --- QA-09..QA-16 regression tests ---------------------------------------------------------


def test_qa13_pdf_keeps_xmp_and_docinfo_separate(do_sign: SignFn, do_verify: VerifyFn) -> None:
    import pikepdf

    pdf = pikepdf.new()
    pdf.add_blank_page()
    pdf.docinfo["/Subject"] = "subj"
    pdf.docinfo["/Title"] = "the title"
    with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False) as m:
        m["dc:description"] = "xmp desc"
    buf = io.BytesIO()
    pdf.save(buf)
    out = do_sign(buf.getvalue(), "d.pdf").output
    assert out is not None
    with pikepdf.open(io.BytesIO(out)) as p:
        assert str(p.docinfo["/Subject"]) == "subj" and str(p.docinfo["/Title"]) == "the title"
        assert str(p.docinfo["/Author"]) == "Test Author"
        md = p.open_metadata()
        assert md["dc:description"] == "xmp desc" and md["dc:creator"] == ["Test Author"]
    assert do_verify(out, "d.pdf").status is Status.VALID


def test_qa09_damaged_signed_png_is_modified(do_sign: SignFn, do_verify: VerifyFn) -> None:
    from sign_artifacts.formats.png import parse_chunks
    from sign_artifacts.verify import Reason

    out = do_sign(fx.make_png(), "a.png").output
    assert out is not None
    idat = next(c for c in parse_chunks(out) if c.type == b"IDAT")
    r = do_verify(fx.flip_byte(out, idat.offset + 20), "a.png")  # CRC now wrong
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING
    assert "damaged or was modified" in r.detail and "malformed signature" not in r.detail


def test_qa11_json_and_quiet_consistency(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    res = r.invoke(cli, ["pubkey", "--json"])
    doc = json.loads(res.stdout)
    assert doc["keys"][0]["fingerprint"].startswith("SHA256:") and "Publish" not in res.output
    res = r.invoke(cli, ["pubkey", "-q"])
    assert res.stdout.startswith("ssh-ed25519 ") and "Publish" not in res.output
    f = tmp_path / "a.txt"
    f.write_bytes(b"x\n")
    one = json.loads(r.invoke(cli, ["sign", "--json", str(f)]).stdout)
    assert isinstance(one, dict) and isinstance(one["warnings"], list)
    signed = tmp_path / "a.signed.txt"
    many = json.loads(r.invoke(cli, ["inspect", "--json", str(signed), str(f)]).stdout)
    assert isinstance(many, list) and len(many) == 2


def test_qa12_clean_error_messages(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    bad = tmp_path / "broken.pdf"
    bad.write_bytes(b"%PDF-1.7\ngarbage")
    res = r.invoke(cli, ["sign", str(bad)])
    assert res.exit_code == 5 and "BytesIO" not in res.output
    fake = tmp_path / "fake.zip"
    fake.write_bytes(b"PK")
    res = r.invoke(cli, ["sign", str(fake)])
    assert res.output.count("fake.zip:") == 1


def test_qa02_ad12_hint_and_qa03_json(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    p = tmp_path / "enc.pdf"
    p.write_bytes(fx.make_pdf(2, encrypted=True))
    res = r.invoke(cli, ["sign", str(p)])
    assert res.exit_code == 5 and "--sidecar-only" in res.output
    res = r.invoke(cli, ["--json", "verify", str(p)])
    assert res.exit_code == 5 and json.loads(res.stdout)["status"] == "ERROR"


def test_qa14_inspect_full_header(tmp_path: Path, do_sign: SignFn) -> None:
    from sign_artifacts.inspect import inspect_file
    from sign_artifacts.trust import TrustStore

    out = do_sign(b"body with (c) 2020 someone \xc2\xa9\n", "n.py").output
    assert out is not None
    p = tmp_path / "n.py"
    p.write_bytes(out)
    header = inspect_file(p, trust=TrustStore()).metadata["header"]
    assert header[0].startswith("© 2026 Test Author. All rights reserved. No part")
    assert header[-1].startswith("Signed with sign-artifacts (key ed25519:")
    assert any("prior written permission" in x for x in header)
    assert not any("someone" in x for x in header)


def test_qa15_file_modes(tmp_path: Path, home: Path) -> None:
    import os

    if os.name != "posix":
        pytest.skip("POSIX permissions")
    r = _setup(tmp_path)
    assert ((home / "config.toml").stat().st_mode & 0o777) == 0o600
    f = tmp_path / "d.zip"
    f.write_bytes(b"PK")
    assert r.invoke(cli, ["sign", "--sidecar-only", str(f)]).exit_code == 0
    assert ((tmp_path / "d.zip.sig").stat().st_mode & 0o777) == 0o644


def test_qa16_progressive_jpeg_stays_progressive(do_sign: SignFn, do_verify: VerifyFn) -> None:
    buf = io.BytesIO()
    fx.noise_image("RGB", (320, 240)).save(buf, "JPEG", quality=90, progressive=True)
    out = do_sign(buf.getvalue(), "p.jpg").output
    assert out is not None
    im = Image.open(io.BytesIO(out))
    assert im.info.get("progressive") or im.info.get("progression")
    assert do_verify(out, "p.jpg").status is Status.VALID

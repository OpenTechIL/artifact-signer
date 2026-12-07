"""Rev 2 features: TDM, tiled watermark, bundled font, verify display, pubkey alias."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pikepdf
import pytest
from click.testing import CliRunner
from PIL import ImageFont

from sign_artifacts.cli import cli
from sign_artifacts.errors import MalformedSignature
from sign_artifacts.formats import image_common
from sign_artifacts.formats.webp import _riff_chunks
from sign_artifacts.statement import Statement
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Status, display_status, render_human
from sign_artifacts.xmp import DMI_PROHIBITED

from . import fixtures as fx
from .conftest import SignFn, VerifyFn
from .imgutil import diff_bbox, load

ROOT = Path(__file__).resolve().parents[1]


def _xmp_of(name: str, data: bytes) -> str:
    if name.endswith(".png"):
        from sign_artifacts.formats.png import parse_chunks, parse_itxt

        for c in parse_chunks(data):
            if c.type == b"iTXt":
                kw, _, text = parse_itxt(c.data)
                if kw == "XML:com.adobe.xmp":
                    return text
    if name.endswith(".jpg"):
        from sign_artifacts.formats.jpeg import XMP_ID, parse_header_segments

        segs, _ = parse_header_segments(data)
        return next(s.payload for s in segs if s.payload.startswith(XMP_ID)).decode()
    if name.endswith(".webp"):
        return dict(_riff_chunks(data))[b"XMP "].decode()
    with pikepdf.open(io.BytesIO(data)) as pdf:
        return str(pdf.open_metadata())


MAKERS = {"a.png": fx.make_png, "a.jpg": fx.make_jpeg, "a.webp": fx.make_webp, "a.pdf": fx.make_pdf}


@pytest.mark.parametrize("name", sorted(MAKERS))
def test_tdm_only_with_flag(name: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    off = do_sign(MAKERS[name](), name)
    on = do_sign(MAKERS[name](), name, tdm=True)
    assert off.output is not None and on.output is not None
    assert "DataMining" not in _xmp_of(name, off.output)
    xmp_on = _xmp_of(name, on.output)
    assert "plus:DataMining" in xmp_on and DMI_PROHIBITED in xmp_on  # U-9 resolved for PDF too
    assert on.statement.tdm_reserved and not off.statement.tdm_reserved
    assert b"tdm_reserved" not in off.statement.to_bytes()
    assert do_verify(on.output, name, on.sidecar).status is Status.VALID


def test_tdm_in_text_header(do_sign: SignFn) -> None:
    out = do_sign(b"x\n", "a.txt", tdm=True).output
    assert out is not None
    assert "Text and data mining and AI training are not permitted." in " ".join(
        out.decode().split()
    )


def test_statement_tdm_field_rules(do_sign: SignFn) -> None:
    st = do_sign(b"x\n", "a.txt", tdm=True).statement
    raw = st.to_bytes()
    assert b'"tdm_reserved":true' in raw and Statement.parse(raw).tdm_reserved
    for bad in (b'"tdm_reserved":false', b'"tdm_reserved":"yes"', b'"tdm_reserved":null'):
        with pytest.raises(MalformedSignature):
            Statement.parse(raw.replace(b'"tdm_reserved":true', bad))


@pytest.mark.parametrize("name", ["a.png", "a.jpg", "a.webp"])
def test_tiled_watermark(name: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    src = MAKERS[name]()
    corner = do_sign(src, name).output
    tiled = do_sign(src, name, watermark="tiled")
    assert corner is not None and tiled.output is not None
    assert load(tiled.output).size == load(src).size
    if name != "a.jpg":  # lossless: compare the changed region
        c_box = diff_bbox(src, corner)
        t_box = diff_bbox(src, tiled.output)
        assert c_box is not None and t_box is not None
        assert (t_box[2] - t_box[0]) * (t_box[3] - t_box[1]) > 4 * (c_box[2] - c_box[0]) * (
            c_box[3] - c_box[1]
        ), "tiled layer must cover much more of the image than the corner mark"
        w, h = load(src).size
        assert t_box[0] < w // 4 and t_box[1] < h // 4
    assert do_verify(tiled.output, name, tiled.sidecar).status is Status.VALID


def test_config_tiled_and_none(do_sign: SignFn, config: object) -> None:
    from dataclasses import replace

    src = fx.make_png()
    cfg = replace(config, image=replace(config.image, watermark="none"))  # type: ignore[attr-defined]
    assert diff_bbox(src, do_sign(src, "a.png", config=cfg).output) is None  # type: ignore[arg-type]
    # the per-run option wins over config
    out = do_sign(src, "a.png", config=cfg, watermark="corner").output
    assert out is not None and diff_bbox(src, out) is not None


def test_bundled_font_used_and_licensed() -> None:
    fonts = ROOT / "src" / "sign_artifacts" / "fonts"
    assert (fonts / "DejaVuSans.ttf").is_file()
    lic = (fonts / "LICENSE-DejaVu.txt").read_text()
    assert "Bitstream" in lic and "DejaVu" in lic
    from sign_artifacts.config import ImageConfig

    f = image_common._font(ImageConfig(), 20)
    assert isinstance(f, ImageFont.FreeTypeFont) and f.getname()[0] == "DejaVu Sans"


def test_bundled_font_missing_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from sign_artifacts.config import ImageConfig

    monkeypatch.setattr(image_common, "BUNDLED_FONT", "does-not-exist.ttf")
    warnings: list[str] = []
    assert image_common._font(ImageConfig(), 20, warnings) is not None
    assert any("bundled font" in w for w in warnings)


def test_repo_hygiene() -> None:
    gi = (ROOT / ".gitignore").read_text().splitlines()
    for pat in ("*.key", "keys/", ".sign-artifacts/"):
        assert pat in gi


# --- verify display (FR-12/13, §4 human output) --------------------------------------------


def test_verify_display_snapshots(
    do_sign: SignFn, do_verify: VerifyFn, signer: object, other_signer: object
) -> None:
    res = do_sign(b"hello\n", "t.txt")
    out = res.output
    assert out is not None
    kid = signer.key_id  # type: ignore[attr-defined]
    valid = do_verify(out, "t.txt")
    fp = valid.fingerprint
    assert render_human(valid) == [
        "VALID  t.txt",
        "  signer:    Test Author <author@example.invalid>",
        f'  key:       {kid}  {fp}  (trusted: "Test Author", active)',
        "  signed at: 2026-01-02T03:04:05Z (claimed by signer, not independently timestamped)",
        f"  sha256:    {valid.content_hash}  (text/v1, embedded)",
        "  license:   All rights reserved.",
        "  note:      Proves this file is unchanged since it was signed with this key.",
        "             It does not prove authorship or creation date.",
    ]
    modified = do_verify(out.replace(b"hello", b"HELLO"), "t.txt")
    lines = render_human(modified)
    assert lines[0] == "INVALID (MODIFIED)  t.txt"
    assert lines[-2].startswith("  note:      The file was changed after signing. Any re-save,")
    assert lines[-1] == "  result:    INVALID (MODIFIED) (not verified)"  # H-1: verdict last
    assert "(claimed, NOT verified)" in lines[1]
    header = do_verify(out.replace(b"Signer: Test", b"Signer: Evil"), "t.txt")
    assert display_status(header) == "INVALID (HEADER_MISMATCH)"
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    unknown = do_verify(out, "t.txt", trust_store=ts)
    lines = render_human(unknown)
    assert lines[0] == "UNTRUSTED KEY  t.txt"
    assert "(NOT trusted)" in lines[2]
    assert any("not in your trusted keys" in x and "trust add" in x for x in lines)
    unsigned = do_verify(b"plain\n", "p.txt")
    assert render_human(unsigned) == [
        "UNSIGNED  p.txt",
        "  note:      No sign-artifacts signature found (embedded or p.txt.sig).",
    ]
    j = valid.to_json()
    assert set(j) >= {
        "file",
        "status",
        "reason",
        "detail",
        "container",
        "canon",
        "format",
        "content_hash",
        "key_id",
        "fingerprint",
        "key_trusted",
        "key_status",
        "signer",
        "created",
        "license",
        "warnings",
    }
    assert j["key_trusted"] is True and j["key_status"] == "active" and j["canon"] == "text/v1"
    assert unknown.to_json()["key_trusted"] is False
    assert unknown.to_json()["display"] == "UNTRUSTED KEY"


def _setup(tmp_path: Path) -> CliRunner:
    r = CliRunner()
    assert (
        r.invoke(
            cli, ["init", "--name", "Test Author", "--email", "author@example.invalid"]
        ).exit_code
        == 0
    )
    assert r.invoke(cli, ["keygen", "--no-passphrase"]).exit_code == 0
    return r


def test_cli_pubkey_and_alias(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    res = r.invoke(cli, ["pubkey"])
    assert res.exit_code == 0
    assert res.stdout.startswith("ssh-ed25519 ") and "Test Author <author@example.invalid>" in (
        res.stdout
    )
    assert "Fingerprint: SHA256:" in res.stderr and "trust add" in res.stderr
    assert "Key-Id:" in res.stderr and "Publish" in res.stderr
    alias = r.invoke(cli, ["export-pubkey"])
    assert alias.exit_code == 0 and alias.stdout == res.stdout
    out = tmp_path / "k.json"
    res = r.invoke(cli, ["pubkey", "--format", "json", "-o", str(out)])
    assert res.exit_code == 0 and json.loads(out.read_text())["type"] == "sign-artifacts/keys"
    assert f"trust add {out}" in res.stderr
    assert "pubkey" in r.invoke(cli, ["--help"]).output


def test_cli_verify_human_and_quiet(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    f = tmp_path / "a.md"
    f.write_bytes(b"# hi\n")
    assert r.invoke(cli, ["sign", str(f)]).exit_code == 0
    signed = tmp_path / "a.signed.md"
    res = r.invoke(cli, ["verify", str(signed)])
    assert res.exit_code == 0
    assert res.output.splitlines()[0] == f"VALID  {signed}"
    assert "claimed by signer, not independently timestamped" in res.output
    assert "does not prove authorship" in res.output
    res = r.invoke(cli, ["-q", "verify", str(signed)])
    assert len(res.output.strip().splitlines()) == 1 and 'signer="Test Author' in res.output
    res = r.invoke(cli, ["--json", "verify", str(signed)])
    assert json.loads(res.stdout)["file"] == str(signed)

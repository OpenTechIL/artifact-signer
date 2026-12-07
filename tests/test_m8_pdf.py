"""M8: PDF footer, metadata, incremental signature, full tamper matrix."""

from __future__ import annotations

import io
import re
from dataclasses import replace
from pathlib import Path

import pikepdf
import pytest

from sign_artifacts.config import Config, IdentityConfig, PdfConfig
from sign_artifacts.errors import UnsupportedInput
from sign_artifacts.formats.pdf import PdfHandler
from sign_artifacts.formats.pdf_incremental import SIG_KEY
from sign_artifacts.formats.pdf_stamp import fit_text, pdf_literal, rotation_cm, text_width
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn

H = PdfHandler()
P = Path("d.pdf")
pypdf = pytest.importorskip("pypdf")


def _open(data: bytes) -> pikepdf.Pdf:
    return pikepdf.open(io.BytesIO(data))


def _all_stream_bytes(data: bytes) -> bytes:
    out = []
    with _open(data) as pdf:
        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                try:
                    out.append(obj.read_bytes())
                except pikepdf.PdfError:
                    pass
    return b"\n".join(out)


@pytest.fixture
def signed(do_sign: SignFn) -> bytes:
    out = do_sign(fx.make_pdf(), "d.pdf").output
    assert out is not None
    return out


def test_roundtrip_and_structure(signed: bytes, do_verify: VerifyFn) -> None:
    r = do_verify(signed, "d.pdf")
    assert r.status is Status.VALID, r.detail
    with _open(signed) as pdf:
        assert pdf.check_pdf_syntax() == []
        assert len(pdf.pages) == 3
        assert str(pdf.docinfo["/Author"]) == "Test Author"
        assert str(pdf.docinfo["/Copyright"]) == "© 2026 Test Author. All rights reserved."
        assert str(pdf.docinfo["/Title"]) == "Test document שלום"
        m = pdf.open_metadata()
        assert m["dc:creator"] == ["Test Author"]
        assert m["dc:rights"] == "© 2026 Test Author. All rights reserved."
        assert m["xmpRights:Marked"] == "True"
        assert m["xmpRights:UsageTerms"].startswith(
            "© 2026 Test Author. All rights reserved. No part of this work"
        )
        assert str(pdf.docinfo["/Rights"]) == m["xmpRights:UsageTerms"]
    reader = pypdf.PdfReader(io.BytesIO(signed))
    assert len(reader.pages) == 3
    for i, page in enumerate(reader.pages):
        text = page.extract_text()
        assert "Test Author" in text and "Verify: sign-artifacts" in text, text
        assert f"Hello page {i + 1}" in text
    assert signed.count(b"%%EOF") == 2


def _visual_pos(page: object) -> list[tuple[float, float]]:
    """Footer text origins mapped to the page's visual frame."""
    pts: list[tuple[float, float]] = []

    def visitor(text: str, cm: list[float], tm: list[float], *_: object) -> None:
        if "Verify" in text or "Test Author" in text:
            x, y = tm[4], tm[5]
            pts.append((x * cm[0] + y * cm[2] + cm[4], x * cm[1] + y * cm[3] + cm[5]))

    page.extract_text(visitor_text=visitor)  # type: ignore[attr-defined]
    box = page.cropbox  # type: ignore[attr-defined]
    llx, lly, urx, ury = (float(v) for v in (box.left, box.bottom, box.right, box.top))
    r = int(page.get("/Rotate", 0)) % 360  # type: ignore[attr-defined]
    out = []
    for ux, uy in pts:
        vx, vy = {
            0: (ux - llx, uy - lly),
            90: (uy - lly, urx - ux),
            180: (urx - ux, ury - uy),
            270: (ury - uy, ux - llx),
        }[r]
        out.append((vx, vy))
    return out


def test_footer_in_visual_bottom_for_each_rotation(do_sign: SignFn) -> None:
    out = do_sign(fx.make_pdf(pages=4, rotate=(0, 90, 180, 270)), "d.pdf").output
    assert out is not None
    reader = pypdf.PdfReader(io.BytesIO(out))
    for page in reader.pages:
        pts = _visual_pos(page)
        assert pts, f"no footer found on page with /Rotate {page.get('/Rotate')}"
        for vx, vy in pts:
            assert 0 <= vy <= 30, (page.get("/Rotate"), vx, vy)
            assert vx >= 0


def test_stamp_helpers() -> None:
    assert rotation_cm(0, 10, 20, 110, 220) == "1 0 0 1 10 20"
    assert rotation_cm(90, 10, 20, 110, 220) == "0 1 -1 0 110 20"
    assert rotation_cm(180, 10, 20, 110, 220) == "-1 0 0 -1 110 220"
    assert rotation_cm(270, 10, 20, 110, 220) == "0 -1 1 0 10 220"
    assert pdf_literal(b"a(b)c\\") == b"a\\(b\\)c\\\\"
    assert text_width(b"A", 1000) == 667
    b, size = fit_text(b"x" * 400, 200, 7.0)
    assert size == 4.0 and b.endswith(b"\x85") and text_width(b, size) <= 200


def test_inherited_resources_and_no_inherited(do_sign: SignFn, do_verify: VerifyFn) -> None:
    for inherited in (True, False):
        src = fx.make_pdf(inherited_resources=inherited, cropbox_offset=False, rotate=(0,))
        out = do_sign(src, "d.pdf").output
        assert out is not None
        assert do_verify(out, "d.pdf").status is Status.VALID
        reader = pypdf.PdfReader(io.BytesIO(out))
        for i, page in enumerate(reader.pages):
            assert f"Hello page {i + 1}" in page.extract_text()  # original font still resolves


def test_privacy_phone(do_sign: SignFn, do_verify: VerifyFn) -> None:
    out = do_sign(fx.make_pdf(), "d.pdf").output
    assert out is not None
    assert b"000-000-0000" not in out and b"000-000-0000" not in _all_stream_bytes(out)
    out2 = do_sign(fx.make_pdf(), "d.pdf", include_phone=True).output
    assert out2 is not None
    assert b"000-000-0000" in _all_stream_bytes(out2)
    assert do_verify(out2, "d.pdf").status is Status.VALID


def test_refusals(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput, match="encrypted"):
        do_sign(fx.make_pdf(encrypted=True), "e.pdf")
    with pytest.raises(UnsupportedInput, match="existing signatures"):
        do_sign(fx.make_pdf(with_sig_field=True), "s.pdf")
    with pytest.raises(UnsupportedInput):
        do_sign(b"%PDF-1.7\ngarbage", "g.pdf")


def test_pdfa_warning(do_sign: SignFn) -> None:
    res = do_sign(fx.make_pdf(pdfa=True), "a.pdf")
    assert any("PDF/A" in w for w in res.warnings)


def test_non_latin1_name(do_sign: SignFn, do_verify: VerifyFn) -> None:
    cfg = Config(identity=IdentityConfig("יהודה Test", "a@b.invalid"))
    with pytest.raises(UnsupportedInput, match="Latin-1"):
        do_sign(fx.make_pdf(), "d.pdf", config=cfg)
    res = do_sign(fx.make_pdf(), "d.pdf", config=replace(cfg, pdf=PdfConfig(footer=False)))
    assert res.output is not None
    assert do_verify(res.output, "d.pdf").status is Status.VALID


def test_options(signed: bytes, do_sign: SignFn, do_verify: VerifyFn) -> None:
    again = do_sign(signed, "d.pdf", license="CC-BY-4.0")  # automatic re-sign
    assert again.output is not None and again.resigned
    assert again.previous is not None and again.previous.status is Status.VALID
    assert do_verify(again.output, "d.pdf").status is Status.VALID
    reader = pypdf.PdfReader(io.BytesIO(again.output))
    assert reader.pages[0].extract_text().count("Verify: sign-artifacts") == 1
    with _open(again.output) as pdf:
        assert "CC BY 4.0" in str(pdf.docinfo["/Copyright"])
    det = do_sign(fx.make_pdf(), "d.pdf", detached=True)
    assert det.output is not None and det.sidecar is not None
    assert H.extract_signature(det.output, P) is None
    assert do_verify(det.output, "d.pdf", det.sidecar).status is Status.VALID
    again_det = do_sign(det.output, "d.pdf")
    assert again_det.resigned and again_det.output is not None
    txt = pypdf.PdfReader(io.BytesIO(again_det.output)).pages[0].extract_text()
    assert txt.count("Verify: sign-artifacts") == 1  # footer not drawn twice
    cfg = Config(
        identity=IdentityConfig("Test Author", "author@example.invalid"),
        pdf=PdfConfig(footer=False),
    )
    nw = do_sign(fx.make_pdf(), "d.pdf", config=cfg)
    assert nw.output is not None
    assert "Verify:" not in pypdf.PdfReader(io.BytesIO(nw.output)).pages[0].extract_text()


# --- tamper matrix -------------------------------------------------------------------------


def _length(signed: bytes) -> int:
    ext = H.extract_signature(signed, P)
    assert ext is not None
    from sign_artifacts.statement import Statement, decode_token

    return Statement.parse(decode_token(ext.token)[0]).content_length


def test_tamper_content_byte(signed: bytes, do_verify: VerifyFn) -> None:
    m = re.search(rb"stream\r?\n", signed)
    assert m
    r = do_verify(fx.flip_byte(signed, m.end() + 3), "d.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.HASH_MISMATCH


def test_tamper_token(signed: bytes, do_verify: VerifyFn) -> None:
    i = signed.rindex(b"(sa1.") + 40
    c = b"A" if signed[i : i + 1] != b"A" else b"B"
    r = do_verify(signed[:i] + c + signed[i + 1 :], "d.pdf")
    assert r.status is Status.INVALID and r.reason in (Reason.BAD_SIGNATURE, Reason.MALFORMED)


def test_remove_container(signed: bytes, do_verify: VerifyFn) -> None:
    assert do_verify(signed[: _length(signed)], "d.pdf").status is Status.UNSIGNED


def test_tail_changes_author(signed: bytes, do_verify: VerifyFn) -> None:
    L = _length(signed)
    tail = signed[L:]
    assert b"(Test Author)" in tail
    r = do_verify(signed[:L] + tail.replace(b"(Test Author)", b"(Evil Author)"), "d.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING


def test_second_incremental_update_handmade(signed: bytes, do_verify: VerifyFn) -> None:
    with _open(signed) as pdf:
        n, g = pdf.trailer.Info.objgen
        size = int(pdf.trailer.Size)
        root = "{} {} R".format(*pdf.Root.objgen)
        ids = [bytes(x).hex() for x in pdf.trailer.ID]
    prev = int(signed.rsplit(b"startxref", 1)[1].split()[0])
    ofs = len(signed)
    obj = f"{n} {g} obj\n<< /Title (Changed) >>\nendobj\n".encode()
    tail = (
        obj
        + (
            f"xref\n{n} 1\n{ofs:010d} {g:05d} n\r\ntrailer\n<< /Size {size} /Root {root} "
            f"/Info {n} {g} R /Prev {prev} /ID [<{ids[0]}> <{ids[1]}>] >>\n"
            f"startxref\n{ofs + len(obj)}\n%%EOF\n"
        ).encode()
    )
    r = do_verify(signed + tail, "d.pdf")
    assert r.status is not Status.VALID
    # The token is gone from the newest Info → UNSIGNED, or the tail check fails.
    assert r.status in (Status.UNSIGNED, Status.INVALID)
    tail2 = tail.replace(
        b"<< /Title (Changed) >>",
        b"<< /Title (Changed) /SignArtifactsSig "
        + signed[signed.rindex(b"(sa1.") :].split(b")", 1)[0]
        + b") >>",
    )
    tail2 = tail2.replace(
        f"startxref\n{ofs + len(obj)}".encode(),
        f"startxref\n{ofs + len(obj) + len(tail2) - len(tail)}".encode(),
    )
    r2 = do_verify(signed + tail2, "d.pdf")
    assert r2.status is Status.INVALID and r2.reason is Reason.MODIFIED_AFTER_SIGNING


def test_second_incremental_update_pypdf(signed: bytes, do_verify: VerifyFn) -> None:
    try:
        w = pypdf.PdfWriter(io.BytesIO(signed), incremental=True)
    except TypeError:
        pytest.skip("pypdf without incremental=True")
    w.add_metadata({"/Subject": "added later"})
    buf = io.BytesIO()
    w.write(buf)
    out = buf.getvalue()
    assert out.startswith(signed[: _length(signed)])
    r = do_verify(out, "d.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.MODIFIED_AFTER_SIGNING


def test_full_rewrite_not_valid(signed: bytes, do_verify: VerifyFn) -> None:
    with _open(signed) as pdf:
        buf = io.BytesIO()
        pdf.save(buf)
    r = do_verify(buf.getvalue(), "d.pdf")
    assert r.status is Status.INVALID


def test_unknown_key(signed: bytes, do_verify: VerifyFn, other_signer: object) -> None:
    ts = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(signed, "d.pdf", trust_store=ts)
    assert r.status is Status.UNKNOWN_KEY and r.embedded_key_consistent is True


def test_non_string_sig_value(signed: bytes, do_verify: VerifyFn) -> None:
    L = _length(signed)
    tail = signed[L:]
    tok_start = tail.index(b"(sa1.")
    tok_end = tail.index(b")", tok_start) + 1
    bad = tail[:tok_start] + b"42" + tail[tok_end:]
    r = do_verify(signed[:L] + bad, "d.pdf")
    assert r.status is Status.INVALID and r.reason is Reason.MALFORMED
    assert SIG_KEY == "/SignArtifactsSig"

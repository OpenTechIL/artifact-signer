"""M10: external oracles (skipped if absent) and the NFR-7 benchmark."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pikepdf
import pytest
from PIL import Image

from sign_artifacts.verify import Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn

EXIFTOOL = shutil.which("exiftool")
QPDF = shutil.which("qpdf")


def _exiftool(path: Path) -> dict[str, object]:
    out = subprocess.run(
        [EXIFTOOL or "exiftool", "-j", "-G1", "-a", str(path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return json.loads(out)[0]  # type: ignore[no-any-return]


@pytest.mark.oracle
@pytest.mark.skipif(EXIFTOOL is None, reason="exiftool not installed")
@pytest.mark.parametrize(
    "name,maker", [("a.jpg", fx.make_jpeg), ("a.png", fx.make_png), ("a.webp", fx.make_webp)]
)
def test_exiftool_images(name: str, maker: object, tmp_path: Path, do_sign: SignFn) -> None:
    res = do_sign(maker(), name)  # type: ignore[operator]
    assert res.output is not None
    p = tmp_path / name
    p.write_bytes(res.output)
    tags = _exiftool(p)
    flat = {k.split(":", 1)[-1]: v for k, v in tags.items()}
    assert flat.get("Artist") == "Test Author"
    assert "Test Author" in str(flat.get("Copyright"))
    assert "Test Author" in str(flat.get("Rights"))
    assert "Test Author" in str(flat.get("Creator"))
    assert str(flat.get("Marked")).lower() == "true"
    for k in tags:
        assert not k.split(":", 1)[-1].startswith("GPS"), k
        assert "SerialNumber" not in k, k


@pytest.mark.oracle
@pytest.mark.skipif(EXIFTOOL is None, reason="exiftool not installed")
def test_exiftool_pdf(tmp_path: Path, do_sign: SignFn) -> None:
    res = do_sign(fx.make_pdf(), "a.pdf")
    assert res.output is not None
    p = tmp_path / "a.pdf"
    p.write_bytes(res.output)
    flat = {k.split(":", 1)[-1]: v for k, v in _exiftool(p).items()}
    assert flat.get("Author") == "Test Author"
    assert "Test Author" in str(flat.get("Rights"))


@pytest.mark.oracle
@pytest.mark.skipif(QPDF is None, reason="qpdf CLI not installed (pikepdf check is always on)")
def test_qpdf_check(tmp_path: Path, do_sign: SignFn) -> None:
    res = do_sign(fx.make_pdf(), "a.pdf")
    assert res.output is not None
    p = tmp_path / "a.pdf"
    p.write_bytes(res.output)
    r = subprocess.run(
        [QPDF or "qpdf", "--check", str(p)], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.slow
def test_benchmark_20mb_png(do_sign: SignFn, do_verify: VerifyFn) -> None:
    im = Image.frombytes("RGB", (3000, 2400), os.urandom(3000 * 2400 * 3))
    buf = io.BytesIO()
    im.save(buf, "PNG", compress_level=1)
    data = buf.getvalue()
    assert len(data) > 20_000_000
    t0 = time.perf_counter()
    res = do_sign(data, "big.png")
    t1 = time.perf_counter()
    assert res.output is not None
    assert do_verify(res.output, "big.png").status is Status.VALID
    t2 = time.perf_counter()
    assert t1 - t0 < 5.0, f"sign took {t1 - t0:.2f}s"
    assert t2 - t1 < 5.0, f"verify took {t2 - t1:.2f}s"


@pytest.mark.slow
def test_benchmark_100_page_pdf(do_sign: SignFn, do_verify: VerifyFn) -> None:
    pdf = pikepdf.new()
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type1, BaseFont=pikepdf.Name.Helvetica
        )
    )
    for i in range(100):
        pdf.add_blank_page()
        page = pdf.pages[i]
        page.obj.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
        page.obj.Contents = pdf.make_stream(
            b"BT /F1 12 Tf "
            + b" ".join(f"72 {700 - 12 * j} Td (line {j}) Tj".encode() for j in range(40))
            + b" ET"
        )
    buf = io.BytesIO()
    pdf.save(buf)
    t0 = time.perf_counter()
    res = do_sign(buf.getvalue(), "big.pdf")
    t1 = time.perf_counter()
    assert res.output is not None
    assert do_verify(res.output, "big.pdf").status is Status.VALID
    t2 = time.perf_counter()
    assert t1 - t0 < 5.0 and t2 - t1 < 5.0, (t1 - t0, t2 - t1)

"""Per-page footer content stream with rotation handling (ARCHITECTURE §3.5)."""

from __future__ import annotations

from typing import Any

import pikepdf
from pikepdf import Name

from ..errors import UnsupportedInput
from ._helvetica_widths import HELVETICA_WINANSI_WIDTHS as WIDTHS

MARGIN_X = 18.0
BASELINE_Y = 12.0
MIN_SIZE = 4.0
ELLIPSIS = b"\x85"


def encode_footer(text: str) -> bytes:
    try:
        return text.encode("cp1252")
    except UnicodeEncodeError:
        raise UnsupportedInput(
            "PDF footer needs Latin-1 (WinAnsi) text in v0.1; "
            "set pdf.footer = false or use --sidecar-only"
        ) from None


def text_width(b: bytes, size: float) -> float:
    return sum(WIDTHS[c] for c in b) * size / 1000.0


def fit_text(b: bytes, avail: float, size: float) -> tuple[bytes, float]:
    while text_width(b, size) > avail and size > MIN_SIZE:
        size = max(MIN_SIZE, size - 0.25)
    if text_width(b, size) > avail:
        while b and text_width(b + ELLIPSIS, size) > avail:
            b = b[:-1]
        b = b.rstrip() + ELLIPSIS
    return b, size


def pdf_literal(b: bytes) -> bytes:
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _inherited(page: pikepdf.Dictionary, key: str) -> Any:
    node: Any = page
    seen = 0
    while node is not None and seen < 64:
        if key in node:
            return node[key]
        node = node.get("/Parent")
        seen += 1
    return None


def page_box(page: pikepdf.Dictionary) -> tuple[float, float, float, float]:
    box = _inherited(page, "/CropBox")
    if box is None:
        box = _inherited(page, "/MediaBox")
    if box is None:
        box = [0, 0, 612, 792]
    x0, y0, x1, y1 = (float(v) for v in box)
    return min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)


def rotation_cm(r: int, llx: float, lly: float, urx: float, ury: float) -> str:
    m = {
        0: (1, 0, 0, 1, llx, lly),
        90: (0, 1, -1, 0, urx, lly),
        180: (-1, 0, 0, -1, urx, ury),
        270: (0, -1, 1, 0, llx, ury),
    }[r]
    return " ".join(
        f"{v:g}" if isinstance(v, int) else f"{v:.4f}".rstrip("0").rstrip(".") for v in m
    )


def make_font(pdf: pikepdf.Pdf) -> pikepdf.Object:
    return pdf.make_indirect(
        pikepdf.Dictionary(
            Type=Name.Font,
            Subtype=Name.Type1,
            BaseFont=Name.Helvetica,
            Encoding=Name.WinAnsiEncoding,
        )
    )


def stamp_page(page: pikepdf.Page, font: pikepdf.Object, text: bytes, font_size: float) -> None:
    obj = page.obj
    llx, lly, urx, ury = page_box(obj)
    w, h = urx - llx, ury - lly
    rot = _inherited(obj, "/Rotate")
    r = (int(rot) if rot is not None else 0) % 360
    if r not in (0, 90, 180, 270):
        r = 0
    vis_w = w if r in (0, 180) else h
    if "/Resources" not in obj:
        inherited = _inherited(obj, "/Resources")
        obj.Resources = (
            pikepdf.Dictionary(dict(inherited.items()))
            if inherited is not None
            else pikepdf.Dictionary()
        )
    elif obj.Resources.is_indirect:
        # Do not mutate a resources dict shared with other pages.
        obj.Resources = pikepdf.Dictionary(dict(obj.Resources.items()))
    if "/Font" in obj.Resources and obj.Resources.Font.is_indirect:
        obj.Resources.Font = pikepdf.Dictionary(dict(obj.Resources.Font.items()))
    fname = page.add_resource(font, Name.Font, prefix="SAFoot")
    b, size = fit_text(text, vis_w - 2 * MARGIN_X, font_size)
    tw = text_width(b, size)
    x = (vis_w - tw) / 2
    stamp = (
        (
            "Q\nq\n/Artifact <</Type /Pagination /Subtype /Footer>> BDC\n"
            f"{rotation_cm(r, llx, lly, urx, ury)} cm\nBT\n{fname} {size:.2f} Tf\n0.35 g\n"
            f"{x:.2f} {BASELINE_Y:.2f} Td\n"
        ).encode("ascii")
        + b"("
        + pdf_literal(b)
        + b") Tj\nET\nEMC\nQ\n"
    )
    page.contents_add(b"q\n", prepend=True)
    page.contents_add(stamp)

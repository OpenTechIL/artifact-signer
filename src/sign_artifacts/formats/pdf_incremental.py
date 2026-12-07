"""Writer + strict validator for our single incremental update (ARCHITECTURE §3.5)."""

from __future__ import annotations

import hashlib
import io
import re
from typing import TYPE_CHECKING

import pikepdf

from ..errors import TamperError, UnsupportedInput

if TYPE_CHECKING:
    from ..statement import Statement

SIG_KEY = "/SignArtifactsSig"
_TAIL_RE = re.compile(
    rb"\A(\d+) (\d+) obj\n(<<.*>>)\nendobj\nxref\n\1 1\n(\d{10}) (\d{5}) n\r\n"
    rb"trailer\n(<<.*?>>)\nstartxref\n(\d+)\n%%EOF\r?\n?\Z",
    re.DOTALL,
)
_STARTXREF_RE = re.compile(rb"startxref\s+(\d+)\s+%%EOF\s*\Z")
_ALLOWED_TRAILER = {"/Size", "/Root", "/Info", "/Prev", "/ID"}
MODIFIED = "MODIFIED_AFTER_SIGNING"


def last_startxref(b: bytes) -> int:
    m = _STARTXREF_RE.search(b[-1024:])
    if not m:
        raise UnsupportedInput("PDF: cannot find the final startxref")
    return int(m.group(1))


def check_postconditions(b: bytes) -> None:
    if not b.rstrip(b"\r\n").endswith(b"%%EOF") or not b.endswith((b"\n", b"\r")):
        raise UnsupportedInput("PDF writer post-condition failed: no trailing %%EOF line")
    with pikepdf.open(io.BytesIO(b)) as pdf:
        if "/ID" not in pdf.trailer:
            raise UnsupportedInput("PDF writer post-condition failed: no trailer /ID")
        if "/Info" not in pdf.trailer or not pdf.trailer.Info.is_indirect:
            raise UnsupportedInput("PDF writer post-condition failed: /Info is not indirect")


def append_signature(b: bytes, token: str) -> bytes:
    with pikepdf.open(io.BytesIO(b)) as pdf:
        info_obj = pdf.trailer.Info
        n, g = info_obj.objgen
        size = int(pdf.trailer.Size)
        root_n, root_g = pdf.Root.objgen
        ids = [bytes(x) for x in pdf.trailer.ID]
        info = pikepdf.Dictionary(dict(info_obj.items()))
        info[SIG_KEY] = pikepdf.String(token)
        body = info.unparse()
    prev = last_startxref(b)
    ofs = len(b)
    obj = f"{n} {g} obj\n".encode() + body + b"\nendobj\n"
    xref_ofs = ofs + len(obj)
    tail = obj + (
        f"xref\n{n} 1\n{ofs:010d} {g:05d} n\r\n"
        f"trailer\n<< /Size {size} /Root {root_n} {root_g} R /Info {n} {g} R /Prev {prev} "
        f"/ID [<{ids[0].hex()}> <{ids[1].hex()}>] >>\n"
        f"startxref\n{xref_ofs}\n%%EOF\n"
    ).encode("ascii")
    return b + tail


def validate_tail(bp: bytes, st: Statement, token: str) -> bytes:
    """Return the signed prefix ``bp[:L]`` or raise TamperError(MODIFIED_AFTER_SIGNING).

    Security review M-1/L-1: the unsigned tail must be byte-identical to what
    ``append_signature(prefix, token)`` produces. Nothing else is accepted: no extra objects,
    no duplicate keys, no different whitespace, no second update.
    """

    def fail(why: str) -> TamperError:
        return TamperError(MODIFIED, f"PDF modified after signing ({why})")

    length = st.content_length
    if not 0 < length < len(bp):
        raise fail("signed length out of range")
    prefix = bp[:length]
    if not prefix.rstrip(b"\r\n").endswith(b"%%EOF"):
        raise fail("signed region does not end at %%EOF")
    if hashlib.sha256(prefix).hexdigest() != st.content_hash:
        return prefix  # the caller reports HASH_MISMATCH
    try:
        expected = append_signature(prefix, token)
    except (pikepdf.PdfError, UnsupportedInput, ValueError, KeyError, AttributeError) as e:
        from .pdf import _clean

        raise fail(f"signed revision is unreadable: {_clean(e)}") from None
    if bp != expected:
        if not _TAIL_RE.match(bp[length:]):
            raise fail("unexpected data after the signed region")
        raise fail("the update after the signed region is not the signature-only update")
    return prefix

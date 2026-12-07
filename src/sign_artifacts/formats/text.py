"""Text / Markdown / code handler (format=text, canon=text/v1; ARCHITECTURE §3.1)."""

from __future__ import annotations

import re
import textwrap
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from .. import armor
from ..errors import MalformedSignature, MultipleSignatures, TamperError, UnsupportedInput
from .base import Extracted, SignContext
from .comment_styles import HASH, NONE, TEXT_EXTENSIONS, CommentStyle, style_for

if TYPE_CHECKING:
    from ..statement import Statement

BOM = "﻿"
_EOL_RE = re.compile(r"\r\n|\r|\n")
_CODING_RE = re.compile(r"^[ \t\f]*#.*?coding[:=]")
_WS_RE = re.compile(r"^[ \t]*$")


def _style(path: Path) -> CommentStyle:
    return style_for(path.suffix) or NONE


def _decode(data: bytes) -> str:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise UnsupportedInput("text input must be valid UTF-8; use --sidecar-only") from None
    if "\x00" in text:
        raise UnsupportedInput("text input contains NUL bytes; use --sidecar-only")
    return text


def _split(text: str) -> list[tuple[str, str]]:
    """Split into (line, eol) pairs; the last pair may have eol == ''."""
    out: list[tuple[str, str]] = []
    pos = 0
    for m in _EOL_RE.finditer(text):
        out.append((text[pos : m.start()], m.group()))
        pos = m.end()
    if pos < len(text):
        out.append((text[pos:], ""))
    return out


def dominant_eol(text: str) -> str:
    crlf = text.count("\r\n")
    bare = text.count("\n") - crlf
    return "\r\n" if crlf > 0 and crlf >= bare else "\n"


def _locate(lines: list[str], style: CommentStyle) -> tuple[int, int, int] | None:
    """Find the trailing container. Returns (start, begin, end) line indexes or None."""
    p = style.prefix
    begin_line, end_line = p + armor.BEGIN, p + armor.END
    begins = [i for i, x in enumerate(lines) if x == begin_line]
    if not begins:
        return None
    i = begins[-1]
    j = next((k for k in range(i + 1, len(lines)) if lines[k] == end_line), None)
    if j is None:
        raise MalformedSignature("signature block has BEGIN but no END line")
    k = j + 1
    if style.f_close and k < len(lines) and lines[k] == style.f_close:
        k += 1
    if not all(_WS_RE.match(x) for x in lines[k:]):
        return None  # BEGIN/END pair inside the content, not a trailing container
    start = i
    if style.f_open and i > 0 and lines[i - 1] == style.f_open:
        start = i - 1
    # A second well-formed container right before this one?
    rest = lines[:start]
    while rest and _WS_RE.match(rest[-1]):
        rest.pop()
    if rest and style.f_close and rest[-1] == style.f_close:
        rest.pop()
    if rest and rest[-1] == end_line and begin_line in rest:
        raise MultipleSignatures("more than one signature block at the end of the file")
    return start, i, j


def canon(data: bytes, style: CommentStyle) -> bytes:
    """text/v1 canonicalization: the signed content of ``data``."""
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise MalformedSignature("text is not valid UTF-8") from None
    text = text.removeprefix(BOM)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    loc = _locate(lines, style)
    if loc is not None:
        text = "\n".join(lines[: loc[0]])
    text = text.rstrip("\n") + "\n"
    if text == "\n":
        text = ""
    return text.encode("utf-8")


def _insertion_index(pairs: list[tuple[str, str]], style: CommentStyle) -> int:
    n = 0
    if pairs and pairs[0][0].startswith("#!"):
        n = 1
    if style is HASH:
        for idx in (0, 1):
            if idx >= n and idx < len(pairs) and _CODING_RE.match(pairs[idx][0]):
                n = idx + 1
    if n == 0 and pairs and pairs[0][0].lstrip().startswith("<?xml"):
        first = pairs[0][0]
        if "?>" in first:
            n = 1
    if style.header_mode == "visible" and n == 0 and pairs and pairs[0][0] in ("---", "+++"):
        fence = pairs[0][0]
        close = next((k for k in range(1, len(pairs)) if pairs[k][0] == fence), None)
        if close is not None:
            n = close + 1
    return n


def header_lines(ctx: SignContext, style: CommentStyle) -> list[str]:
    n = ctx.notice
    sig_line = f"Signed with sign-artifacts (key {ctx.key_id}); signature block at end of file."
    if style.header_mode == "visible":
        contact = f"<{ctx.identity.email}>"
        if ctx.identity.phone:
            contact += f" | {ctx.identity.phone}"
        return [f"{n.extended} Contact: {contact} {sig_line}", ""]
    width = 78 - len(style.prefix)
    notice_lines = textwrap.wrap(
        n.extended, width=width, break_long_words=False, break_on_hyphens=False
    ) or [n.extended]
    body = [*notice_lines, f"Contact: {n.contact}", sig_line]
    if style.header_mode == "wrapped":
        return [style.open, *body, style.close, ""]
    return [(style.prefix + x).rstrip() if x else "" for x in body] + [""]


class TextHandler:
    format_id: ClassVar[str] = "text"
    canon_id: ClassVar[str] = "text/v1"
    extensions: ClassVar[frozenset[str]] = TEXT_EXTENSIONS
    embeds_signature: ClassVar[bool] = True

    def detect(self, data: bytes, path: Path) -> bool:
        if path.suffix.lower() not in self.extensions or b"\x00" in data:
            return False
        try:
            data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return False
        return True

    def check_supported(self, data: bytes, path: Path) -> None:
        _decode(data)

    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        style = _style(path)
        text = _decode(data)
        bom = text.startswith(BOM)
        text = text.removeprefix(BOM)
        eol = dominant_eol(text)
        header = header_lines(ctx, style)
        if style.close == "-->" and any("--" in x for x in header[1:-2]):
            raise UnsupportedInput(
                "notice text contains '--', which cannot go in an HTML/XML comment"
            )
        if style.close == "*/" and any("*/" in x for x in header[1:-2]):
            raise UnsupportedInput("notice text contains '*/'")
        pairs = _split(text)
        n = _insertion_index(pairs, style)
        if n > 0 and pairs[n - 1][1] == "":
            pairs[n - 1] = (pairs[n - 1][0], eol)
        head = "".join(x + eol for x in header)
        before = "".join(a + b for a, b in pairs[:n])
        after = "".join(a + b for a, b in pairs[n:])
        if after and not _EOL_RE.search(after[-1]):
            after += eol
        return ((BOM if bom else "") + before + head + after).encode("utf-8")

    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        return data

    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes:
        return canon(data, _style(path))

    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes:
        from ..statement import decode_token

        style = _style(path)
        text = _decode(data)
        eol = dominant_eol(text.removeprefix(BOM))
        if text and not text.endswith(("\n", "\r")):
            text += eol
        stmt, sig = decode_token(token)
        fields = armor.ArmorFields(
            version="1",
            signer=f"{ctx.identity.name} <{ctx.identity.email}>",
            key_id=ctx.key_id,
            created=ctx.created_str,
        )
        lines = [
            style.prefix + x for x in armor.render_lines(statement=stmt, sig=sig, fields=fields)
        ]
        closers = {style.f_close, style.close} - {""}
        if any(c in x for c in closers for x in lines):
            raise UnsupportedInput(
                "your name/email contains a comment-closing sequence "
                f"({' or '.join(sorted(closers))}) that cannot go in a {path.suffix} comment"
            )
        if style.f_open:
            lines = [style.f_open, *lines, style.f_close]
        footer = ("" if not text.removeprefix(BOM) else eol) + "".join(x + eol for x in lines)
        return (text + footer).encode("utf-8")

    def _lines(self, data: bytes) -> list[str]:
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise MalformedSignature("text is not valid UTF-8") from None
        return text.removeprefix(BOM).replace("\r\n", "\n").replace("\r", "\n").split("\n")

    def extract_signature(self, data: bytes, path: Path) -> Extracted | None:
        style = _style(path)
        lines = self._lines(data)
        loc = _locate(lines, style)
        if loc is None:
            self._detect_moved_block(lines, style)
            return None
        start, i, j = loc
        # The wrapper lines are part of the canonical block (C-1): require them exactly.
        if style.f_open and start != i - 1:
            raise MalformedSignature(f"signature block must be preceded by {style.f_open!r}")
        if style.f_close and (j + 1 >= len(lines) or lines[j + 1] != style.f_close):
            raise MalformedSignature(f"signature block must be followed by {style.f_close!r}")
        token, fields = armor.parse_lines(self._unprefix(lines[i : j + 1], style))
        return Extracted(token=token, span=None, armor_fields=fields)

    @staticmethod
    def _unprefix(block: list[str], style: CommentStyle) -> list[str]:
        p = style.prefix
        raw: list[str] = []
        for x in block:
            if not x.startswith(p):
                raise MalformedSignature("signature block line without comment prefix")
            raw.append(x[len(p) :])
        return raw

    def _detect_moved_block(self, lines: list[str], style: CommentStyle) -> None:
        """L-3: a genuine signature block followed by extra content is tampering, not UNSIGNED."""
        p = style.prefix
        begins = [k for k, x in enumerate(lines) if x == p + armor.BEGIN]
        if not begins:
            return
        i = begins[-1]
        j = next((k for k in range(i + 1, len(lines)) if lines[k] == p + armor.END), None)
        if j is None:
            return
        try:
            token, _ = armor.parse_lines(self._unprefix(lines[i : j + 1], style))
            from ..statement import Statement, decode_token

            Statement.parse(decode_token(token)[0])
        except (MalformedSignature, MultipleSignatures):
            return  # just text that looks like a block (e.g. documentation)
        raise TamperError(
            "MODIFIED_AFTER_SIGNING",
            "content was added after the signature block (the file was modified after signing)",
        )

    def strip_signature(self, data: bytes, path: Path) -> bytes:
        style = _style(path)
        text = _decode(data)
        bom = text.startswith(BOM)
        pairs = _split(text.removeprefix(BOM))
        loc = _locate([a for a, _ in pairs], style)
        if loc is None:
            return data
        keep = pairs[: loc[0]]
        while keep and _WS_RE.match(keep[-1][0]):
            keep.pop()
        out = "".join(a + b for a, b in keep)
        return ((BOM if bom else "") + out).encode("utf-8")

    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]:
        """QA-14: the whole header block (all wrapped lines), found from its last line upward."""
        style = _style(path)
        lines = self._lines(data)[:80]
        p = style.prefix
        end = next(
            (k for k, x in enumerate(lines) if "Signed with sign-artifacts (key " in x), None
        )
        header: list[str] = []
        if end is not None:
            k = end
            while k >= 0:
                x = lines[k]
                if not x.strip() or x in (style.open, "---", "+++") or (p and not x.startswith(p)):
                    break
                if k < end and x.startswith("#!"):
                    break
                header.insert(0, x[len(p) :].strip() if p else x.strip())
                k -= 1
        return {"comment_style": style.name, "header": header}

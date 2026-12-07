"""Hostile-string handling (security review C-1, H-1).

Unsafe characters are C0/C1 controls (including DEL and U+0085), the Unicode line and
paragraph separators (U+2028, U+2029) and bidi embedding/override/isolate controls. They can
end comments in some languages (JS/C#) or drive a terminal (ESC sequences).
"""

from __future__ import annotations

import unicodedata

BIDI_CONTROLS = frozenset([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])


def is_unsafe(c: str, *, allow: str = "") -> bool:
    if c in allow:
        return False
    if ord(c) in BIDI_CONTROLS:
        return True
    return unicodedata.category(c) in ("Cc", "Zl", "Zp")


def first_unsafe(s: str, *, allow: str = "") -> str | None:
    return next((c for c in s if is_unsafe(c, allow=allow)), None)


def escape(s: str) -> str:
    """Make an untrusted string safe to print: unsafe characters become \\xNN / \\uNNNN."""
    out = []
    for c in s:
        if is_unsafe(c):
            o = ord(c)
            out.append(f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}")
        else:
            out.append(c)
    return "".join(out)

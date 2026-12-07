"""EXIF sanitization (ARCHITECTURE §3.7)."""

from __future__ import annotations

import unicodedata

from PIL import Image

from .formats.base import SignContext

GPS_IFD = 0x8825
EXIF_IFD = 0x8769
INTEROP_IFD = 0xA005
HOST_COMPUTER = 0x013C
ARTIST = 0x013B
COPYRIGHT = 0x8298
ORIENTATION = 0x0112
DEVICE_TAGS = (0xA430, 0xA431, 0xA435, 0x927C)  # CameraOwnerName, BodySerial, LensSerial, MakerNote
_POINTERS = (EXIF_IFD, GPS_IFD, INTEROP_IFD, 0x014A)  # 0x014A SubIFDs
EXIF_PREFIX = b"Exif\x00\x00"

_FOLD = str.maketrans(
    {
        "©": "(c)",
        "®": "(r)",
        "–": "-",
        "—": "-",
        "‘": "'",
        "’": "'",
        "“": '"',
        "”": '"',
        "…": "...",
        "·": "-",
    }
)


def ascii_fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.translate(_FOLD))
    return "".join(c for c in s if c.isascii() and (c.isprintable() or c == " "))


def fold_drops_letters(s: str) -> bool:
    """True if ascii_fold would drop letters/digits entirely (e.g. Hebrew), not just accents."""
    for c in s.translate(_FOLD):
        if c.isascii() or unicodedata.category(c)[0] not in "LN":
            continue
        if not any(x.isascii() and x.isalnum() for x in unicodedata.normalize("NFKD", c)):
            return True
    return False


SEE_XMP = "(see XMP dc:creator)"
XP_AUTHOR = 0x9C9D


def load_exif(raw: bytes | None) -> Image.Exif | None:
    if not raw:
        return None
    e = Image.Exif()
    try:
        e.load(raw if raw.startswith(EXIF_PREFIX) else EXIF_PREFIX + raw)
    except Exception:
        return None
    return e


def sanitize_exif(src: Image.Exif | None, ctx: SignContext, *, transposed: bool = False) -> bytes:
    """Return ``Exif\\0\\0`` + TIFF with privacy tags removed and Artist/Copyright set."""
    keep = ctx.options.keep_exif
    strip_gps = ctx.image.strip_gps and not keep
    strip_dev = ctx.image.strip_device_ids and not keep
    out = Image.Exif()
    had_gps = False
    if src is not None:
        try:
            for tag, val in src.items():
                if tag in _POINTERS:
                    continue
                if tag == HOST_COMPUTER and strip_dev:
                    continue
                out[tag] = val
            ex = src.get_ifd(EXIF_IFD)
            if ex:
                dst = out.get_ifd(EXIF_IFD)
                for tag, val in ex.items():
                    if tag == INTEROP_IFD or (strip_dev and tag in DEVICE_TAGS):
                        continue
                    dst[tag] = val
            gps = src.get_ifd(GPS_IFD)
            had_gps = bool(gps) or GPS_IFD in src
            if gps and not strip_gps:
                out.get_ifd(GPS_IFD).update(gps)
            out.tobytes()  # make sure the copy serializes
        except Exception:
            ctx.warnings.append(
                f"{ctx.source_name}: source EXIF could not be copied; writing a minimal EXIF block"
            )
            out = Image.Exif()
    if had_gps and strip_gps:
        ctx.warnings.append(
            f"{ctx.source_name}: GPS location removed from EXIF (use --keep-exif to keep it)"
        )
    name = ctx.identity.name
    if fold_drops_letters(name):
        # QA-07: EXIF Artist/Copyright are ASCII. Never leave them blank or garbled: point to
        # XMP (full Unicode) and also write Windows XPAuthor (UTF-16LE).
        folded = ascii_fold(name).strip()
        artist = (
            folded if folded and not any(fold_drops_letters(w) for w in name.split()) else SEE_XMP
        )
        out[ARTIST] = artist
        out[COPYRIGHT] = ascii_fold(ctx.notice.notice.replace(name, artist))
        out[XP_AUTHOR] = name.encode("utf-16-le") + b"\x00\x00"
        ctx.warnings.append(
            f"{ctx.source_name}: EXIF Artist/Copyright are ASCII-only, so the name is written "
            f"there as {artist!r}; the full name is in XMP (dc:creator) and EXIF XPAuthor"
        )
    else:
        out[ARTIST] = ascii_fold(name)
        out[COPYRIGHT] = ascii_fold(ctx.notice.notice)
    if transposed:
        out[ORIENTATION] = 1
    raw = out.tobytes()
    if not raw.startswith(EXIF_PREFIX):
        raw = EXIF_PREFIX + raw
    return raw

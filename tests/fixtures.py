"""Generated test fixtures. No binaries are committed."""

from __future__ import annotations

import io
import random
import struct

import pikepdf
from PIL import Image, ImageCms
from PIL.PngImagePlugin import PngInfo

GPS_MARK = b"GPSMARKN"
SERIAL = "BODYSERIAL123"
LENS_SERIAL = "LENSSERIAL456"
OWNER = "Camera Owner Person"
MAKERNOTE = b"MAKERNOTE-SERIAL-789"
HOST = "secret-host-computer"
THUMB_MARK = b"THUMBNAIL-ORIGINAL"


# --- EXIF (hand-built TIFF so we control GPS / IFD1 / MakerNote) -----------------------------


def _ifd(
    entries: list[tuple[int, int, bytes]], base: int, next_ifd: int = 0
) -> tuple[bytes, bytes]:
    """entries: (tag, type, value_bytes). Returns (ifd_bytes, extra_data). Big-endian."""
    sizes = {1: 1, 2: 1, 3: 2, 4: 4, 7: 1}
    entries = sorted(entries)
    ifd_len = 2 + 12 * len(entries) + 4
    extra = b""
    body = struct.pack(">H", len(entries))
    for tag, typ, val in entries:
        count = len(val) // sizes[typ]
        if len(val) <= 4:
            body += struct.pack(">HHI", tag, typ, count) + val.ljust(4, b"\0")
        else:
            off = base + ifd_len + len(extra)
            body += struct.pack(">HHII", tag, typ, count, off)
            extra += val + (b"\0" if len(val) % 2 else b"")
    body += struct.pack(">I", next_ifd)
    return body, extra


def _ascii(s: str) -> bytes:
    return s.encode() + b"\0"


def make_exif(
    *, gps: bool = True, orientation: int = 1, device: bool = True, thumbnail: bool = True
) -> bytes:
    """Return b'Exif\\0\\0' + TIFF with IFD0, Exif IFD, GPS IFD and IFD1 (thumbnail)."""
    header = b"MM\x00\x2a" + struct.pack(">I", 8)
    # Layout: IFD0 at 8, then exif IFD, gps IFD, IFD1 at computed offsets.
    ifd0_entries_base = [
        (0x010F, 2, _ascii("TestMake")),
        (0x0112, 3, struct.pack(">H", orientation)),
    ]
    if device:
        ifd0_entries_base.append((0x013C, 2, _ascii(HOST)))
    exif_entries = [(0x9003, 2, _ascii("2020:01:01 00:00:00"))]
    if device:
        exif_entries += [
            (0xA430, 2, _ascii(OWNER)),
            (0xA431, 2, _ascii(SERIAL)),
            (0xA435, 2, _ascii(LENS_SERIAL)),
            (0x927C, 7, MAKERNOTE),
        ]
    gps_entries = [
        (0x0000, 1, b"\x02\x03\x00\x00"),
        (0x0001, 2, b"N\0"),
        (0x001B, 7, GPS_MARK + b"\0" * 8),
    ]
    ifd1_entries = [(0x0103, 3, struct.pack(">H", 6)), (0x010E, 2, THUMB_MARK + b"\0")]

    # Two passes: first compute sizes with placeholder pointers.
    def build(ptr_exif: int, ptr_gps: int, ptr_ifd1: int) -> tuple[bytes, int, int, int]:
        e0 = [*ifd0_entries_base, (0x8769, 4, struct.pack(">I", ptr_exif))]
        if gps:
            e0.append((0x8825, 4, struct.pack(">I", ptr_gps)))
        ifd0, x0 = _ifd(e0, 8, ptr_ifd1 if thumbnail else 0)
        off = 8 + len(ifd0) + len(x0)
        exif_ifd, xe = _ifd(exif_entries, off)
        exif_off = off
        off += len(exif_ifd) + len(xe)
        gps_off = off
        gps_ifd, xg = _ifd(gps_entries, off) if gps else (b"", b"")
        off += len(gps_ifd) + len(xg)
        ifd1_off = off
        ifd1, x1 = _ifd(ifd1_entries, off) if thumbnail else (b"", b"")
        blob = ifd0 + x0 + exif_ifd + xe + gps_ifd + xg + ifd1 + x1
        return blob, exif_off, gps_off, ifd1_off

    _, a, b, c = build(0, 0, 0)
    blob, a2, b2, c2 = build(a, b, c)
    assert (a, b, c) == (a2, b2, c2)
    return b"Exif\x00\x00" + header + blob


def srgb_icc() -> bytes:
    return ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()


def noise_image(
    mode: str = "RGB", size: tuple[int, int] = (640, 480), seed: int = 1
) -> Image.Image:
    rnd = random.Random(seed)
    w, h = size
    im = Image.new("RGB", size)
    px = bytes(rnd.getrandbits(8) for _ in range(64 * 64 * 3))
    tile = Image.frombytes("RGB", (64, 64), px)
    for x in range(0, w, 64):
        for y in range(0, h, 64):
            im.paste(tile, (x, y))
    if mode == "RGBA":
        im = im.convert("RGBA")
        im.putalpha(200)
    elif mode == "P":
        im = im.convert("P", palette=Image.Palette.ADAPTIVE)
    elif mode == "L":
        im = im.convert("L")
    return im


def make_png(
    mode: str = "RGB",
    size: tuple[int, int] = (640, 480),
    *,
    with_text_chunks: bool = True,
    with_exif_gps: bool = True,
    icc: bool = False,
) -> bytes:
    im = noise_image(mode, size)
    info = PngInfo()
    if with_text_chunks:
        info.add_text("Comment", "/Users/someone/private/path")
        info.add_itxt("Description", "source text chunk", zip=False)
    kw: dict[str, object] = {"pnginfo": info}
    if with_exif_gps:
        kw["exif"] = make_exif(gps=True)
    if icc:
        kw["icc_profile"] = srgb_icc()
    buf = io.BytesIO()
    im.save(buf, "PNG", **kw)
    return buf.getvalue()


def make_apng() -> bytes:
    a, b = noise_image(size=(64, 64), seed=1), noise_image(size=(64, 64), seed=2)
    buf = io.BytesIO()
    a.save(buf, "PNG", save_all=True, append_images=[b])
    return buf.getvalue()


def make_jpeg(
    *,
    size: tuple[int, int] = (640, 480),
    with_exif_gps: bool = True,
    orientation: int = 1,
    icc: bool = True,
    cmyk: bool = False,
) -> bytes:
    im = noise_image("RGB", size)
    kw: dict[str, object] = {"quality": 90}
    if cmyk:
        im = im.convert("CMYK")
    if with_exif_gps or orientation != 1:
        kw["exif"] = make_exif(gps=with_exif_gps, orientation=orientation)
    if icc and not cmyk:
        kw["icc_profile"] = srgb_icc()
    buf = io.BytesIO()
    im.save(buf, "JPEG", **kw)
    return buf.getvalue()


def make_webp(
    *, lossless: bool = True, animated: bool = False, with_exif_gps: bool = True
) -> bytes:
    im = noise_image("RGB", (320, 240))
    buf = io.BytesIO()
    kw: dict[str, object] = {"lossless": lossless}
    if not lossless:
        kw["quality"] = 80
    if with_exif_gps:
        kw["exif"] = make_exif(gps=True)
    if animated:
        im.save(buf, "WEBP", save_all=True, append_images=[noise_image("RGB", (320, 240), 3)], **kw)
    else:
        im.save(buf, "WEBP", **kw)
    return buf.getvalue()


def make_pdf(
    pages: int = 3,
    *,
    rotate: tuple[int, ...] = (0, 90, 180, 270),
    cropbox_offset: bool = True,
    inherited_resources: bool = True,
    encrypted: bool = False,
    with_sig_field: bool = False,
    pdfa: bool = False,
    title: str = "Test document שלום",
) -> bytes:
    pdf = pikepdf.new()
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type1, BaseFont=pikepdf.Name.Times_Roman
        )
    )
    for i in range(pages):
        size = (612, 792) if i % 2 == 0 else (842, 595)
        pdf.add_blank_page(page_size=size)
        page = pdf.pages[i]
        content = f"BT /F1 18 Tf 72 300 Td (Hello page {i + 1}) Tj ET".encode()
        page.obj.Contents = pdf.make_stream(content)
        page.obj.Rotate = rotate[i % len(rotate)] if rotate else 0
        if cropbox_offset and i % 2 == 0:
            page.obj.CropBox = pikepdf.Array([20, 30, 592, 762])
        if inherited_resources:
            if "/Resources" in page.obj:
                del page.obj["/Resources"]
        else:
            page.obj.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    if inherited_resources:
        pdf.Root.Pages.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
    pdf.docinfo["/Title"] = title
    pdf.docinfo["/Producer"] = "test-fixture"
    if with_sig_field:
        field = pdf.make_indirect(pikepdf.Dictionary(FT=pikepdf.Name.Sig, T=pikepdf.String("Sig1")))
        pdf.Root.AcroForm = pikepdf.Dictionary(Fields=pikepdf.Array([field]), SigFlags=3)
    if pdfa:
        with pdf.open_metadata(set_pikepdf_as_editor=False) as m:
            m["pdfaid:part"] = "2"
            m["pdfaid:conformance"] = "B"
    buf = io.BytesIO()
    kw: dict[str, object] = {}
    if encrypted:
        kw["encryption"] = pikepdf.Encryption(owner="owner", user="user")
    pdf.save(buf, **kw)
    return buf.getvalue()


def flip_byte(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)

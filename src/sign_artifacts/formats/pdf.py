"""PDF handler (format=pdf, canon=pdf-incremental/v1; ARCHITECTURE §3.5)."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

import pikepdf

from ..errors import MalformedSignature, TamperError, UnsupportedInput
from ..xmp import DMI_PROHIBITED, PLUS_NS, SA_NS, web_statement
from .base import Extracted, SignContext
from .pdf_incremental import SIG_KEY, append_signature, check_postconditions, validate_tail
from .pdf_stamp import encode_footer, make_font, stamp_page

if TYPE_CHECKING:
    from ..statement import Statement


ENCRYPTED_HINT = (
    "encrypted PDF is not supported; sign it with --sidecar-only (the file is left untouched "
    "and the signature goes to <file>.sig)"
)


def _clean(msg: object) -> str:
    """QA-12: qpdf messages name the in-memory stream object; drop that noise."""
    text = re.sub(r"stream <_io\.BytesIO object at 0x[0-9a-fA-F]+>:?\s*", "", str(msg))
    return re.sub(r"<_io\.BytesIO object at 0x[0-9a-fA-F]+>", "input", text).strip()


def _open(data: bytes) -> pikepdf.Pdf:
    try:
        return pikepdf.open(io.BytesIO(data))
    except pikepdf.PasswordError:
        raise UnsupportedInput(ENCRYPTED_HINT) from None
    except pikepdf.PdfError as e:
        raise UnsupportedInput(f"cannot parse PDF: {_clean(e)}") from None


def _register_namespaces() -> None:
    """Give our XMP namespaces readable prefixes (U-9); pikepdf would otherwise use ns0."""
    try:
        from pikepdf.models.metadata import PdfMetadata

        PdfMetadata.register_xml_namespace(PLUS_NS, "plus")
        PdfMetadata.register_xml_namespace(SA_NS, "sa")
    except (ImportError, AttributeError):  # pragma: no cover - older pikepdf
        pass


_register_namespaces()


def _save(pdf: pikepdf.Pdf) -> bytes:
    buf = io.BytesIO()
    pdf.save(
        buf,
        linearize=False,
        qdf=False,
        deterministic_id=True,
        object_stream_mode=pikepdf.ObjectStreamMode.disable,
        compress_streams=True,
    )
    return buf.getvalue()


def _has_sig_field(fields: Any, depth: int = 0) -> bool:
    if fields is None or depth > 32:
        return False
    for f in fields:
        if f.get("/FT") == pikepdf.Name.Sig:
            return True
        if "/Kids" in f and _has_sig_field(f.Kids, depth + 1):
            return True
    return False


def _xmp_size_ok(pdf: pikepdf.Pdf, limit: int = 1 << 20) -> bool:
    """Security review M-3: never inflate an unbounded XMP stream for inspect."""
    from .png import bounded_inflate

    meta = pdf.Root.get("/Metadata")
    if not isinstance(meta, pikepdf.Stream):
        return True
    raw = meta.read_raw_bytes()
    filt = meta.get("/Filter")
    if filt is None:
        return len(raw) <= limit
    if filt == pikepdf.Name.FlateDecode:
        try:
            bounded_inflate(raw, limit)
        except MalformedSignature:
            return False
        return True
    return False  # other / chained filters: do not decode


class PdfHandler:
    format_id: ClassVar[str] = "pdf"
    canon_id: ClassVar[str] = "pdf-incremental/v1"
    extensions: ClassVar[frozenset[str]] = frozenset({".pdf"})
    embeds_signature: ClassVar[bool] = True

    def detect(self, data: bytes, path: Path) -> bool:
        return b"%PDF-" in data[:1024]

    def check_supported(self, data: bytes, path: Path) -> None:
        with _open(data) as pdf:
            if pdf.is_encrypted:
                raise UnsupportedInput(ENCRYPTED_HINT)
            root = pdf.Root
            sig_flags = 0
            fields = None
            if "/AcroForm" in root:
                sig_flags = int(root.AcroForm.get("/SigFlags", 0))
                fields = root.AcroForm.get("/Fields")
            if "/Perms" in root or sig_flags & 1 or _has_sig_field(fields):
                raise UnsupportedInput(
                    "PDF already carries a digital signature; signing it "
                    "would break existing signatures; use --sidecar-only"
                )

    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        if not ctx.pdf.footer or ctx.options.resign:
            return data
        text = (
            f"{ctx.notice.notice} Contact: {ctx.notice.contact}. "
            f"Verify: sign-artifacts, key {ctx.key_id}."
        )
        encoded = encode_footer(text)
        with _open(data) as pdf:
            font = make_font(pdf)
            for page in pdf.pages:
                stamp_page(page, font, encoded, ctx.pdf.font_size)
            return _save(pdf)

    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes:
        with _open(data) as pdf:
            if SIG_KEY in pdf.docinfo:
                del pdf.docinfo[SIG_KEY]
            # QA-13: update_docinfo=False, so neither side overwrites the other: the document's
            # own docinfo (/Title, /Subject, ...) and XMP (dc:description, ...) stay as they are,
            # and only our fields are written to each, explicitly.
            with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=False) as m:
                if m.get("pdfaid:part"):
                    ctx.warnings.append(
                        f"{ctx.source_name}: output will no longer be PDF/A conformant"
                    )
                m["dc:creator"] = [ctx.identity.name]
                m["dc:rights"] = ctx.notice.notice
                m["xmpRights:Marked"] = "True"
                m["xmpRights:UsageTerms"] = ctx.notice.extended
                ws = web_statement(ctx)
                if ws:
                    m["xmpRights:WebStatement"] = ws
                if ctx.notice.tdm_reserved:
                    m["{" + PLUS_NS + "}DataMining"] = DMI_PROHIBITED
                m["{" + SA_NS + "}KeyId"] = ctx.key_id
            pdf.docinfo["/Author"] = ctx.identity.name
            pdf.docinfo["/Copyright"] = ctx.notice.notice
            pdf.docinfo["/Rights"] = ctx.notice.extended
            out = _save(pdf)
        check_postconditions(out)
        return out

    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes:
        if ext is None or st is None:
            return data
        return validate_tail(data, st, ext.token)

    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes:
        return append_signature(data, token)

    def extract_signature(self, data: bytes, path: Path) -> Extracted | None:
        pdf = _open(data)  # UnsupportedInput for corrupt/encrypted input (QA-03/08)
        with pdf:
            val = pdf.trailer.Info.get(SIG_KEY) if "/Info" in pdf.trailer else None
            if val is None:
                if SIG_KEY.encode() + b" (sa1." in data:
                    # L-3: an older revision carries our signature, the newest one dropped it.
                    raise TamperError(
                        "MODIFIED_AFTER_SIGNING",
                        "a later update removed the signature (the PDF was modified after signing)",
                    )
                return None
            if not isinstance(val, pikepdf.String):
                raise MalformedSignature(f"{SIG_KEY} is not a string")
            try:
                token = bytes(val).decode("ascii")
            except UnicodeDecodeError:
                raise MalformedSignature(f"{SIG_KEY} is not ASCII") from None
        return Extracted(token=token, span=None)

    def strip_signature(self, data: bytes, path: Path) -> bytes:
        from ..statement import Statement, decode_token

        try:
            ext = self.extract_signature(data, path)
            if ext is None:
                return data
            st = Statement.parse(decode_token(ext.token)[0])
            return validate_tail(data, st, ext.token)
        except (TamperError, MalformedSignature):
            return data  # apply_metadata removes the key during its full rewrite

    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]:
        with _open(data) as pdf:
            info = {str(k): str(v) for k, v in pdf.docinfo.items() if k != SIG_KEY}
            if not _xmp_size_ok(pdf):
                return {
                    "docinfo": info,
                    "xmp": {"error": "XMP larger than 1 MiB; not parsed"},
                    "pages": len(pdf.pages),
                }
            m = pdf.open_metadata()
            xmp = {
                k: str(m.get(k))
                for k in (
                    "dc:creator",
                    "dc:rights",
                    "xmpRights:Marked",
                    "xmpRights:UsageTerms",
                    "xmpRights:WebStatement",
                )
                if m.get(k) is not None
            }
            return {"docinfo": info, "xmp": xmp, "pages": len(pdf.pages)}

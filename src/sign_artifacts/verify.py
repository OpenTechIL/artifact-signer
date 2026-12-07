"""Verification algorithm and results (ARCHITECTURE §4)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import armor
from .errors import (
    MalformedSignature,
    MultipleSignatures,
    SignArtifactsError,
    TamperError,
    UnsupportedInput,
)
from .formats import REGISTRY
from .formats.base import Extracted, FormatHandler
from .formats.sidecar import DETACHED_CANON, sidecar_path
from .keys import key_id_for, ssh_fingerprint
from .statement import Statement, b64url_decode, decode_token, signing_input
from .textsafe import escape
from .trust import TrustedKey, TrustStore


class Status(StrEnum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNSIGNED = "UNSIGNED"
    UNKNOWN_KEY = "UNKNOWN_KEY"


class Reason(StrEnum):
    MALFORMED = "MALFORMED"
    MULTIPLE_SIGNATURES = "MULTIPLE_SIGNATURES"
    FORMAT_MISMATCH = "FORMAT_MISMATCH"
    HASH_MISMATCH = "HASH_MISMATCH"
    MODIFIED_AFTER_SIGNING = "MODIFIED_AFTER_SIGNING"
    HEADER_MISMATCH = "HEADER_MISMATCH"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    KEY_REVOKED = "KEY_REVOKED"
    KEY_EXPIRED = "KEY_EXPIRED"
    PUBKEY_MISMATCH = "PUBKEY_MISMATCH"


VALID_LIMIT = "proves key possession and integrity, not authorship or creation date"
INVALID_HINT = (
    "the file was changed after signing (e.g. re-saved, re-encoded, or metadata stripped "
    "by a website or social network); any change breaks the signature"
)


@dataclass(frozen=True)
class VerifyResult:
    path: Path
    status: Status
    reason: Reason | None
    detail: str
    container: Literal["embedded", "sidecar"] | None
    format: str | None
    statement: Statement | None = None
    key: TrustedKey | None = None
    embedded_key_consistent: bool | None = None
    content_hash: str | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def key_status(self) -> str | None:
        if self.key is None:
            return None
        if self.key.revoked:
            return "revoked"
        return "retired" if self.key.valid_to is not None else "active"

    @property
    def fingerprint(self) -> str | None:
        if self.key is not None:
            return ssh_fingerprint(self.key.public_raw)
        if self.statement is not None:
            try:
                return ssh_fingerprint(b64url_decode(self.statement.pubkey))
            except MalformedSignature:
                return None
        return None

    def to_json(self) -> dict[str, object]:
        st = self.statement
        return {
            "file": str(self.path),
            "status": str(self.status),
            "display": display_status(self),
            "reason": str(self.reason) if self.reason else None,
            "detail": self.detail,
            "container": self.container,
            "canon": st.canon if st else None,
            "format": self.format,
            "content_hash": self.content_hash,
            "key_id": st.key_id if st else None,
            "fingerprint": self.fingerprint,
            "key_trusted": self.key is not None,
            "key_status": self.key_status,
            "signer": dict(st.signer) if st else None,
            "created": st.created if st else None,
            "license": st.license if st else None,
            "embedded_key_consistent": self.embedded_key_consistent,
            "warnings": list(self.warnings),
        }


_MODIFIED = {"HASH_MISMATCH", "MODIFIED_AFTER_SIGNING"}
NOTE_VALID = (
    "Proves this file is unchanged since it was signed with this key.",
    "It does not prove authorship or creation date.",
)
NOTE_INVALID = (
    "The file was changed after signing. Any re-save, re-encode, edit or metadata stripping "
    "(e.g. by social media or messaging apps) breaks the signature. Compare with the original "
    "file."
)


def display_status(r: VerifyResult) -> str:
    """UNKNOWN_KEY → 'UNTRUSTED KEY'; INVALID → 'INVALID (MODIFIED)' / 'INVALID (<reason>)'."""
    if r.status is Status.UNKNOWN_KEY:
        return "UNTRUSTED KEY"
    if r.status is Status.INVALID:
        reason = str(r.reason) if r.reason else "UNKNOWN"
        return "INVALID (MODIFIED)" if reason in _MODIFIED else f"INVALID ({reason})"
    return str(r.status)


def summary_line(r: VerifyResult) -> str:
    """One line per file (used with --quiet). Untrusted strings are escaped (H-1)."""
    parts = [display_status(r), escape(str(r.path))]
    st = r.statement
    if st:
        parts += [
            f'signer="{escape(st.signer.get("name", ""))} <{escape(st.signer.get("email", ""))}>"',
            f"key={escape(st.key_id)}",
            f"created={escape(st.created)}",
        ]
    return "  ".join(parts)


def _license_text(st: Statement) -> str:
    from .notice import LICENSES

    phrase = LICENSES.get(st.license, (st.license, None))[0]
    return escape(phrase) + (" Text and data mining reserved." if st.tdm_reserved else "")


def render_human(r: VerifyResult) -> list[str]:
    """Labelled, explanatory output for one file (FR-12, FR-13).

    Every string that comes from the file is escaped (H-1). For anything but VALID the
    statement is attacker-controlled, so it is labelled as a claim and the verdict is repeated
    on the last line, after all untrusted fields.
    """
    valid = r.status is Status.VALID
    lines = [f"{display_status(r)}  {escape(str(r.path))}"]
    st = r.statement
    if st is not None:
        signer = f"{escape(st.signer.get('name', ''))} <{escape(st.signer.get('email', ''))}>"
        if st.signer.get("phone"):
            signer += f" | {escape(st.signer['phone'])}"
        lines.append(f"  signer:    {signer}" + ("" if valid else "  (claimed, NOT verified)"))
        if r.key is not None:
            who = f'"{escape(r.key.name)}", ' if r.key.name else ""
            trusted = f"(trusted: {who}{r.key_status})"
        else:
            trusted = "(NOT trusted)"
        lines.append(f"  key:       {escape(st.key_id)}  {r.fingerprint or ''}  {trusted}")
        lines.append(
            f"  signed at: {escape(st.created)} (claimed by signer, not independently timestamped)"
        )
        where = f"{st.canon}, {r.container}" if r.container else st.canon
        lines.append(f"  sha256:    {r.content_hash or st.content_hash}  ({escape(where)})")
        lines.append(f"  license:   {_license_text(st)}")
    if valid:
        lines.append(f"  note:      {NOTE_VALID[0]}")
        lines.append(f"             {NOTE_VALID[1]}")
        return lines
    if r.status is Status.INVALID:
        lines.append(f"  reason:    {escape(r.detail)}")
        if str(r.reason) in _MODIFIED:
            lines.append(f"  note:      {NOTE_INVALID}")
    elif r.status is Status.UNKNOWN_KEY:
        kid = escape(st.key_id) if st else "?"
        lines.append(
            f"  note:      Signed with key {kid}, which is not in your trusted keys. "
            "Get the owner's published public key and run: sign-artifacts trust add "
            "<file> (or verify --pubkey <file>)."
        )
        if r.embedded_key_consistent is not None:
            lines.append(
                "             The signature matches the key embedded in the file, but "
                "that key proves nothing on its own."
                if r.embedded_key_consistent
                else "             The signature does NOT even match the key embedded in the file."
            )
    else:
        lines.append(
            f"  note:      No sign-artifacts signature found (embedded or "
            f"{escape(r.path.name)}.sig)."
        )
    if st is not None:
        lines.append(f"  result:    {display_status(r)} (not verified)")
    return lines


def _ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
    except (InvalidSignature, ValueError):
        return False
    return True


_SIGNED_MARKERS = (
    b"sign-artifacts\x00",  # PNG iTXt keyword / JPEG APP11 id
    b"/SignArtifactsSig",  # PDF Info key
    b"-----BEGIN SIGN-ARTIFACTS SIGNATURE-----",  # text block
)


def _looks_signed(data: bytes) -> bool:
    return b"sa1." in data and any(m in data for m in _SIGNED_MARKERS)


def verify_bytes(
    data: bytes,
    filename: str | Path,
    *,
    trust: TrustStore,
    sidecar: bytes | None = None,
) -> VerifyResult:
    """Verify ``data``. Raises UnsupportedInput for input that cannot be parsed at all."""
    r = _verify_core(data, filename, trust=trust, sidecar=sidecar)
    if r.status is Status.INVALID and r.key is None and r.statement is not None:
        # QA-05: report the pin status independently of why the file is INVALID.
        from dataclasses import replace

        r = replace(r, key=trust.get(r.statement.key_id))
    return r


def _verify_core(
    data: bytes,
    filename: str | Path,
    *,
    trust: TrustStore,
    sidecar: bytes | None = None,
) -> VerifyResult:
    path = Path(filename)
    warnings: list[str] = []
    h = REGISTRY.detect(data, path, warnings)
    fmt = h.format_id if h else None

    def res(
        status: Status,
        reason: Reason | None,
        detail: str,
        container: Literal["embedded", "sidecar"] | None = None,
        *,
        statement: Statement | None = None,
        key: TrustedKey | None = None,
        embedded_key_consistent: bool | None = None,
        content_hash: str | None = None,
    ) -> VerifyResult:
        return VerifyResult(
            path=path,
            status=status,
            reason=reason,
            detail=detail,
            container=container,
            format=fmt,
            statement=statement,
            key=key,
            embedded_key_consistent=embedded_key_consistent,
            content_hash=content_hash,
            warnings=warnings,
        )

    ext: Extracted | None = None
    if h is not None and h.embeds_signature:
        try:
            ext = h.extract_signature(data, path)
        except MultipleSignatures as e:
            return res(Status.INVALID, Reason.MULTIPLE_SIGNATURES, f"INVALID: {e}", "embedded")
        except TamperError as e:
            return res(
                Status.INVALID,
                Reason.MODIFIED_AFTER_SIGNING,
                f"INVALID: {e.detail or 'modified after signing'}; {INVALID_HINT}",
                "embedded",
            )
        except UnsupportedInput as e:
            # The file itself cannot be parsed (corrupt, truncated, encrypted).
            if _looks_signed(data):  # QA-09: it was signed, so this is damage/modification
                return res(
                    Status.INVALID,
                    Reason.MODIFIED_AFTER_SIGNING,
                    f"INVALID: the signed file is damaged or was modified ({e}); {INVALID_HINT}",
                    "embedded",
                )
            if sidecar is None:
                raise  # QA-03/QA-08: operational error (exit 5), not evidence of tampering
            ext = None  # QA-02: e.g. an encrypted PDF signed with --sidecar-only
        except MalformedSignature as e:
            return res(
                Status.INVALID, Reason.MALFORMED, f"INVALID: malformed signature: {e}", "embedded"
            )
        except SignArtifactsError as e:
            return res(
                Status.INVALID, Reason.MALFORMED, f"INVALID: cannot parse file: {e}", "embedded"
            )

    container: Literal["embedded", "sidecar"]
    if ext is not None:
        container = "embedded"
        if sidecar is not None:
            warnings.append(
                "both an embedded signature and a .sig sidecar exist; verified the embedded one"
            )
        token, armor_fields = ext.token, ext.armor_fields
    elif sidecar is not None:
        container = "sidecar"
        try:
            token, armor_fields = armor.parse_sidecar(sidecar)
        except MultipleSignatures as e:
            return res(Status.INVALID, Reason.MULTIPLE_SIGNATURES, f"INVALID: {e}", "sidecar")
        except MalformedSignature as e:
            return res(Status.INVALID, Reason.MALFORMED, f"INVALID: malformed .sig: {e}", "sidecar")
    else:
        return res(Status.UNSIGNED, None, "UNSIGNED: no sign-artifacts signature found")

    try:
        stmt_bytes, sig = decode_token(token)
        st = Statement.parse(stmt_bytes)
    except MalformedSignature as e:
        return res(
            Status.INVALID, Reason.MALFORMED, f"INVALID: malformed signature: {e}", container
        )

    # 5. format / canon binding
    if container == "embedded" and h is not None:
        if st.format != h.format_id or st.canon != h.canon_id:
            return res(
                Status.INVALID,
                Reason.FORMAT_MISMATCH,
                f"INVALID: signature is for {st.format}/{st.canon}, file is "
                f"{h.format_id}/{h.canon_id}",
                container,
                statement=st,
            )
    else:
        ok_fmt = st.format == "binary" or (h is not None and st.format == h.format_id)
        if st.canon != DETACHED_CANON or not ok_fmt:
            return res(
                Status.INVALID,
                Reason.FORMAT_MISMATCH,
                f"INVALID: sidecar is for {st.format}/{st.canon}, file is {fmt or 'binary'}",
                container,
                statement=st,
            )

    # 5b. L-2: the name the file was signed under is bound by the statement. For text, the
    # comment style decides how the bytes render (e.g. .txt → .html), so it must not change.
    signed_name = Path(st.filename)
    if st.format == "text":
        from .formats.comment_styles import NONE, style_for

        was = (style_for(signed_name.suffix) or NONE).name
        now = (style_for(path.suffix) or NONE).name
        if was != now:
            return res(
                Status.INVALID,
                Reason.FORMAT_MISMATCH,
                f"INVALID: signed as {escape(signed_name.suffix or 'no extension')} "
                f"({was} text), but this file is {escape(path.suffix or 'no extension')} "
                f"({now}); renaming changes how it renders",
                container,
                statement=st,
            )
    elif signed_name.suffix.lower() != path.suffix.lower():
        warnings.append(
            f"file extension {escape(path.suffix)!s} differs from the signed name "
            f"{escape(st.filename)}"
        )
    if signed_name.name != path.name and signed_name.suffix.lower() == path.suffix.lower():
        warnings.append(f"file was signed as {escape(st.filename)}")

    # 6. embedded pubkey must hash to key_id
    pub_embedded = b64url_decode(st.pubkey)
    if key_id_for(pub_embedded) != st.key_id:
        return res(
            Status.INVALID,
            Reason.PUBKEY_MISMATCH,
            "INVALID: statement pubkey does not match its key_id",
            container,
            statement=st,
        )

    # 7. content hash
    if container == "embedded" and h is not None:
        try:
            content = h.signed_content(data, ext, st, path)
        except TamperError as e:
            return res(
                Status.INVALID,
                Reason.MODIFIED_AFTER_SIGNING,
                f"INVALID: {e.detail or 'modified after signing'}; {INVALID_HINT}",
                container,
                statement=st,
            )
        except (MalformedSignature, MultipleSignatures) as e:
            return res(Status.INVALID, Reason.MALFORMED, f"INVALID: {e}", container, statement=st)
    else:
        content = data
    digest = hashlib.sha256(content).hexdigest()
    if len(content) != st.content_length or digest != st.content_hash:
        return res(
            Status.INVALID,
            Reason.HASH_MISMATCH,
            f"INVALID: content hash mismatch; {INVALID_HINT}",
            container,
            statement=st,
            content_hash=digest,
        )

    # 8. armor copies (text footer and sidecar)
    if armor_fields:
        expected = {
            "Version": str(st.v),
            "Signer": f"{st.signer.get('name', '')} <{st.signer.get('email', '')}>",
            "Key-Id": st.key_id,
            "Created": st.created,
        }
        for k, v in expected.items():
            if armor_fields.get(k) != v:
                return res(
                    Status.INVALID,
                    Reason.HEADER_MISMATCH,
                    f"INVALID: armor field {k!r} does not match the signed statement",
                    container,
                    statement=st,
                    content_hash=digest,
                )

    # 9. trust
    msg = signing_input(stmt_bytes)
    tk = trust.get(st.key_id)
    if tk is None:
        consistent = _ed_verify(pub_embedded, msg, sig)
        return res(
            Status.UNKNOWN_KEY,
            None,
            f"UNKNOWN_KEY: signed by {st.key_id}, which is not in your trust store "
            "(the key embedded in the file is never trusted); add the author's "
            "published key with `trust add` or `--pubkey`",
            container,
            statement=st,
            embedded_key_consistent=consistent,
            content_hash=digest,
        )

    # 10. signature
    if not _ed_verify(tk.public_raw, msg, sig):
        return res(
            Status.INVALID,
            Reason.BAD_SIGNATURE,
            "INVALID: the signature does not verify under the trusted key",
            container,
            statement=st,
            key=tk,
            content_hash=digest,
        )

    # 11. key status
    created = st.created_dt
    if tk.revoked:
        return res(
            Status.INVALID,
            Reason.KEY_REVOKED,
            f"INVALID: key {tk.key_id} is revoked"
            + (f" ({tk.reason})" if tk.reason else "")
            + "; all of its signatures are untrusted",
            container,
            statement=st,
            key=tk,
            content_hash=digest,
        )
    if tk.valid_to is not None and created > tk.valid_to:
        return res(
            Status.INVALID,
            Reason.KEY_EXPIRED,
            f"INVALID: signature claims {st.created}, after key {tk.key_id} was retired",
            container,
            statement=st,
            key=tk,
            content_hash=digest,
        )
    if tk.valid_from is not None and created < tk.valid_from:
        warnings.append("claimed signing time is before the key's valid_from")

    # 12. valid
    if tk.name and st.signer.get("name") != tk.name:
        warnings.append(
            f"signer name {st.signer.get('name')!r} differs from trusted key name {tk.name!r}"
        )
    if tk.email and st.signer.get("email") != tk.email:
        warnings.append(
            f"signer email {st.signer.get('email')!r} differs from trusted key email {tk.email!r}"
        )
    return res(
        Status.VALID,
        None,
        f"VALID: unmodified since signing by key {tk.key_id}; {VALID_LIMIT}",
        container,
        statement=st,
        key=tk,
        content_hash=digest,
    )


def verify_file(
    path: Path, *, trust: TrustStore | None = None, sig_path: Path | None = None
) -> VerifyResult:
    data = path.read_bytes()
    sc_path = sig_path or sidecar_path(path)
    sidecar = sc_path.read_bytes() if sc_path.exists() else None
    if sig_path is not None and sidecar is None:
        raise FileNotFoundError(f"signature file not found: {sig_path}")
    return verify_bytes(
        data, path, trust=trust if trust is not None else TrustStore.load(), sidecar=sidecar
    )


def handler_for(data: bytes, path: Path) -> FormatHandler | None:
    return REGISTRY.detect(data, path)

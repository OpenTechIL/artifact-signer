"""Sign orchestration (ARCHITECTURE §0.1): notice → metadata → hash → sign → embed → self-verify."""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from . import __version__, armor
from .config import Config
from .errors import SelfVerifyError, SignArtifactsError, UnsupportedInput
from .formats import REGISTRY
from .formats.base import FormatHandler, SignContext, SignOptions
from .formats.comment_styles import TEXT_EXTENSIONS
from .formats.sidecar import DETACHED_CANON, sidecar_path
from .notice import Identity, render_notice
from .signer import Signer
from .statement import Statement, b64url_encode, encode_token, fmt_created, signing_input
from .trust import TrustedKey, TrustStore
from .verify import Status, VerifyResult, verify_bytes

TOOL = f"sign-artifacts/{__version__}"
DETACHED_ONLY_EXTS = frozenset({".json", ".ipynb"})

# Extension hooks (no-ops in v0.1, ARCHITECTURE §2.6 / §9).
PostProcessor = Callable[[bytes, SignContext], bytes]
POST_PROCESSORS: list[PostProcessor] = []


@dataclass
class SignResult:
    output: bytes | None  # signed file bytes (None for --sidecar-only)
    sidecar: bytes | None  # .sig bytes, if any
    statement: Statement
    format: str
    warnings: list[str] = field(default_factory=list)
    resigned: bool = False  # the input already carried a signature, which was replaced
    previous: VerifyResult | None = None  # status of that old signature (FR-15)
    auto_sidecar: bool = False  # JSON / non-UTF-8 text: signed sidecar-only (A-4)
    token: str = ""  # the sa1. token (embedded or in the .sig)


NOTICE_NOT_EMBEDDED = "notice not embedded"


def auto_sidecar_reason(data: bytes, path: Path) -> str | None:
    """Why this input must be signed sidecar-only automatically (AD-13), or None."""
    ext = path.suffix.lower()
    if ext in DETACHED_ONLY_EXTS:
        return (
            f"{path.name}: {NOTICE_NOT_EMBEDDED} ({ext} cannot hold comments); signed with a .sig"
        )
    if ext in TEXT_EXTENSIONS and REGISTRY.detect(data, path) is None:
        return f"{path.name}: {NOTICE_NOT_EMBEDDED} (not valid UTF-8 text); signed with a .sig"
    return None


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def sign_bytes(
    data: bytes,
    filename: str | Path,
    *,
    config: Config,
    signer: Signer,
    options: SignOptions | None = None,
    now: datetime | None = None,
    output_name: str | None = None,
    trust: TrustStore | None = None,
    previous_sidecar: bytes | None = None,
) -> SignResult:
    """Sign ``data`` in memory. ``filename`` drives format detection and comment style.

    An input that is already signed is re-signed automatically (FR-15): the old container is
    replaced and the visible notice is not drawn again. ``trust`` (default: the signer's own
    key) and ``previous_sidecar`` are only used to report the old signature's status.
    """
    options = options or SignOptions()
    path = Path(filename)
    auto_reason = None if options.sidecar_only else auto_sidecar_reason(data, path)
    if auto_reason:
        options = replace(options, sidecar_only=True)
    out_name = output_name or path.name
    created = (now or _now()).astimezone(UTC).replace(microsecond=0)
    identity = Identity.from_config(config.identity, include_phone=options.include_phone)
    rendered = render_notice(config, identity, created, options.license, options.tdm)
    image_cfg = config.image
    if options.jpeg_quality is not None:
        image_cfg = replace(image_cfg, jpeg_quality=options.jpeg_quality)
    ctx = SignContext(
        identity=identity,
        notice=rendered,
        key_id=signer.key_id,
        created=created,
        options=options,
        image=image_cfg,
        pdf=config.pdf,
        source_name=path.name,
    )

    warnings = ctx.warnings
    h = REGISTRY.detect(data, path, warnings)

    if auto_reason:
        warnings.append(auto_reason)
    if options.sidecar_only:
        fmt = h.format_id if h else "binary"
        st, sig = _make_statement(signer, ctx, data, fmt, DETACHED_CANON, out_name)
        sc = _sidecar_bytes(st, sig, ctx)
        _self_verify(data, out_name, signer, sc, ctx)
        return SignResult(
            None,
            sc,
            st,
            fmt,
            warnings,
            auto_sidecar=bool(auto_reason),
            token=encode_token(st.to_bytes(), sig),
        )

    if h is None:
        raise UnsupportedInput(
            f"{path.name}: unsupported file type; use --sidecar-only to sign "
            "it with a detached .sig"
        )
    h.check_supported(data, path)

    already = options.resign or _existing_signature(h, data, path)
    previous: VerifyResult | None = None
    if already:
        store = trust or TrustStore([TrustedKey(signer.key_id, signer.public_raw)])
        previous = verify_bytes(data, path, trust=store, sidecar=previous_sidecar)
        options = replace(options, resign=True)
        ctx.options = options
        data = h.strip_signature(data, path)
        prev = str(previous.status) + (f"/{previous.reason}" if previous.reason else "")
        warnings.append(
            f"{path.name} was already signed (previous signature: {prev}); re-signed, "
            "the visible notice was not applied again"
        )

    b = data
    if not options.resign:
        b = h.apply_notice(b, ctx, path)
    b = h.apply_metadata(b, ctx, path)

    embed = h.embeds_signature and not options.detached
    if embed:
        content = h.signed_content(b, None, None, path)
        st, sig = _make_statement(signer, ctx, content, h.format_id, h.canon_id, out_name)
        token = encode_token(st.to_bytes(), sig)
        out = h.embed_signature(b, token, ctx, path)
        for pp in POST_PROCESSORS:
            out = pp(out, ctx)
        _self_verify(out, out_name, signer, None, ctx)
        return SignResult(out, None, st, h.format_id, warnings, already, previous, token=token)

    st, sig = _make_statement(signer, ctx, b, h.format_id, DETACHED_CANON, out_name)
    sc = _sidecar_bytes(st, sig, ctx)
    _self_verify(b, out_name, signer, sc, ctx)
    return SignResult(
        b, sc, st, h.format_id, warnings, already, previous, token=encode_token(st.to_bytes(), sig)
    )


# Byte markers left by a previous sign run (XMP namespace / text header). They catch files
# whose signature is detached (WebP, --detached), so they are re-signed (not re-watermarked).
_MARKERS = (b"urn:sign-artifacts:xmp:1.0/", b"Signed with sign-artifacts (key ")


def _existing_signature(h: FormatHandler, data: bytes, path: Path) -> bool:
    if h.embeds_signature:
        try:
            if h.extract_signature(data, path) is not None:
                return True
        except SignArtifactsError:
            return True  # malformed/multiple containers count as "signed"; re-sign strips them
    return any(m in data for m in _MARKERS)


def _make_statement(
    signer: Signer, ctx: SignContext, content: bytes, fmt: str, canon: str, out_name: str
) -> tuple[Statement, bytes]:
    ident = ctx.identity
    signer_obj = {"name": ident.name, "email": ident.email}
    if ident.phone:
        signer_obj["phone"] = ident.phone
    if ident.url:
        signer_obj["url"] = ident.url
    st = Statement(
        key_id=signer.key_id,
        pubkey=b64url_encode(signer.public_raw),
        signer=signer_obj,
        notice=ctx.notice.notice,
        license=ctx.notice.license_id,
        license_url=ctx.notice.license_url,
        tdm_reserved=ctx.notice.tdm_reserved,
        created=fmt_created(ctx.created),
        format=fmt,
        canon=canon,
        content_hash=hashlib.sha256(content).hexdigest(),
        content_length=len(content),
        filename=out_name,
        tool=TOOL,
    )
    raw = st.to_bytes()
    return Statement.parse(raw), signer.sign(signing_input(raw))


def _sidecar_bytes(st: Statement, sig: bytes, ctx: SignContext) -> bytes:
    return armor.render_sidecar(statement=st.to_bytes(), sig=sig, fields=armor_fields(st))


def armor_fields(st: Statement) -> armor.ArmorFields:
    return armor.ArmorFields(
        version=str(st.v),
        signer=f"{st.signer['name']} <{st.signer['email']}>",
        key_id=st.key_id,
        created=st.created,
    )


def _self_verify(
    out: bytes, name: str, signer: Signer, sidecar: bytes | None, ctx: SignContext
) -> None:
    trust = TrustStore([TrustedKey(signer.key_id, signer.public_raw)])
    r = verify_bytes(out, name, trust=trust, sidecar=sidecar)
    if r.status is not Status.VALID:
        raise SelfVerifyError(
            f"internal error: output failed self-verification ({r.detail}); nothing was written"
        )


# --- file-level helpers ---------------------------------------------------------------------


def default_output(path: Path, out_dir: Path | None = None) -> Path:
    name = f"{path.stem}.signed{path.suffix}"
    return (out_dir or path.parent) / name


SIDECAR_MODE = 0o644  # QA-15: .sig files are meant to be published


def atomic_write(
    path: Path, data: bytes, mode_from: Path | None = None, mode: int | None = None
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode_from is not None:
            with contextlib.suppress(OSError):
                os.chmod(tmp, mode_from.stat().st_mode & 0o777)
        elif mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@dataclass
class FileSignResult:
    input: Path
    output: Path | None
    sidecar: Path | None
    result: SignResult


def sign_path(
    path: Path,
    *,
    config: Config,
    signer: Signer,
    options: SignOptions | None = None,
    out: Path | None = None,
    out_dir: Path | None = None,
    in_place: bool = False,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
    trust: TrustStore | None = None,
    log_path: Path | None = None,
) -> FileSignResult:
    options = options or SignOptions()
    data = path.read_bytes()
    sidecar_mode = options.sidecar_only or auto_sidecar_reason(data, path) is not None
    old_sc = sidecar_path(path)
    previous_sidecar = old_sc.read_bytes() if old_sc.exists() and not sidecar_mode else None

    if sidecar_mode:
        sc_path = out or sidecar_path((out_dir / path.name) if out_dir else path)
        if sc_path.exists() and not force:
            raise SignArtifactsError(f"{sc_path} exists; use --force to overwrite")
        res = sign_bytes(
            data,
            path,
            config=config,
            signer=signer,
            options=options,
            now=now,
            output_name=path.name,
            trust=trust,
        )
        if not dry_run and res.sidecar is not None:
            atomic_write(sc_path, res.sidecar, mode=SIDECAR_MODE)
        result = FileSignResult(path, None, sc_path, res)
    else:
        if in_place:
            target = path
        else:
            target = out or default_output(path, out_dir)
            if target.resolve() == path.resolve():
                raise SignArtifactsError(
                    "output equals input; use --in-place to overwrite the input"
                )
            if target.suffix.lower() != path.suffix.lower():
                raise SignArtifactsError(
                    f"the output must keep the input's extension ({path.suffix or 'none'})"
                )
        if target.exists() and not force and not in_place:
            raise SignArtifactsError(f"{target} exists; use --force to overwrite")
        res = sign_bytes(
            data,
            path,
            config=config,
            signer=signer,
            options=options,
            now=now,
            output_name=target.name,
            trust=trust,
            previous_sidecar=previous_sidecar,
        )
        sc_target = sidecar_path(target) if res.sidecar is not None else None
        if sc_target is not None and sc_target.exists() and not force and not in_place:
            raise SignArtifactsError(f"{sc_target} exists; use --force to overwrite")
        if not dry_run and res.output is not None:
            atomic_write(target, res.output, mode_from=path)
            if sc_target is not None and res.sidecar is not None:
                atomic_write(sc_target, res.sidecar, mode=SIDECAR_MODE)
        result = FileSignResult(path, target, sc_target, res)

    if options.log and not dry_run:
        _log(result, log_path)
    return result


def _log(r: FileSignResult, log_path: Path | None) -> None:
    from . import signlog

    st = r.result.statement
    try:
        signlog.append(
            signlog.make_entry(
                input_path=r.input,
                output=r.output,
                sidecar=r.sidecar,
                fmt=st.format,
                canon=st.canon,
                content_hash=st.content_hash,
                key_id=st.key_id,
                license_id=st.license,
                created=st.created,
                token_sha256=hashlib.sha256(r.result.token.encode("ascii")).hexdigest(),
            ),
            log_path,
        )
    except OSError as e:
        r.result.warnings.append(f"could not append to the signing log: {e}")


def expand_inputs(items: list[Path], *, recursive: bool) -> list[Path]:
    """Expand directories (with ``recursive``) into supported files (FR-18).

    Skips ``*.signed.*`` outputs and ``*.sig`` sidecars inside directories.
    """
    from .formats import REGISTRY as _R

    exts: set[str] = set(DETACHED_ONLY_EXTS)
    for h in _R.all():
        exts |= set(h.extensions)
    out: list[Path] = []
    for p in items:
        if p.is_dir():
            if not recursive:
                raise SignArtifactsError(f"{p} is a directory; use -r/--recursive")
            for f in sorted(p.rglob("*")):
                if not f.is_file() or f.suffix.lower() not in exts:
                    continue
                if ".signed." in f.name or f.name.endswith(".sig"):
                    continue
                out.append(f)
        else:
            out.append(p)
    return out

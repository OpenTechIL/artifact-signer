"""Public library API."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .config import Config, load_config
from .errors import ConfigError
from .formats.base import SignOptions
from .inspect import InspectReport, inspect_file
from .keys import KeyStore, PassphraseSource
from .pipeline import FileSignResult, SignResult, sign_bytes, sign_path
from .signer import Signer
from .trust import TrustStore
from .verify import Reason, Status, VerifyResult, verify_bytes, verify_file

__all__ = [
    "InspectReport",
    "Reason",
    "SignOptions",
    "SignResult",
    "Status",
    "VerifyResult",
    "inspect_file",
    "load_signer",
    "sign_bytes",
    "sign_file",
    "verify_bytes",
    "verify_file",
]


def load_signer(
    config: Config,
    *,
    key_id: str | None = None,
    passphrase_source: PassphraseSource | None = None,
    keystore: KeyStore | None = None,
) -> Signer:
    kid = key_id or config.active_key
    if not kid:
        raise ConfigError("no active key; run `sign-artifacts keygen`")
    return (keystore or KeyStore()).load_signer(kid, passphrase_source or PassphraseSource())


def sign_file(
    path: Path,
    *,
    config: Config | None = None,
    signer: Signer | None = None,
    options: SignOptions | None = None,
    out: Path | None = None,
    out_dir: Path | None = None,
    in_place: bool = False,
    force: bool = False,
    dry_run: bool = False,
    now: datetime | None = None,
    passphrase_source: PassphraseSource | None = None,
) -> FileSignResult:
    cfg = config or load_config()
    s = signer or load_signer(cfg, passphrase_source=passphrase_source)
    return sign_path(
        path,
        config=cfg,
        signer=s,
        options=options,
        out=out,
        out_dir=out_dir,
        in_place=in_place,
        force=force,
        dry_run=dry_run,
        now=now,
    )


def trust_store(path: Path | None = None) -> TrustStore:
    return TrustStore.load(path)

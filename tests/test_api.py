"""Public library API (api.py / package re-exports)."""

from __future__ import annotations

from pathlib import Path

import pytest

import sign_artifacts as sa
from sign_artifacts.api import load_signer, sign_file, trust_store
from sign_artifacts.config import Config, save_config
from sign_artifacts.errors import ConfigError
from sign_artifacts.keys import KeyStore, PassphraseSource
from sign_artifacts.trust import TrustedKey, TrustStore

from .conftest import FIXED_NOW


def test_reexports() -> None:
    for name in (
        "sign_file",
        "sign_bytes",
        "verify_file",
        "verify_bytes",
        "inspect_file",
        "SignOptions",
        "Status",
        "Reason",
        "load_signer",
    ):
        assert hasattr(sa, name)


def test_sign_file_with_saved_config_and_active_key(
    home: Path, tmp_path: Path, config: Config
) -> None:
    ks = KeyStore(home / "keys")
    rec = ks.generate(passphrase=None, comment="t", now=FIXED_NOW)
    save_config(Config(identity=config.identity, active_key=rec.key_id), home / "config.toml")
    TrustStore([TrustedKey(rec.key_id, rec.public_raw)], path=home / "trusted_keys.json").save()
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello\n")
    r = sign_file(f, now=FIXED_NOW, options=sa.SignOptions(log=False))
    assert r.output == tmp_path / "a.signed.txt"
    assert sa.verify_file(r.output).status is sa.Status.VALID  # default trust store
    assert trust_store().get(rec.key_id) is not None
    rep = sa.inspect_file(r.output)
    assert rep.key_trusted is True


def test_load_signer_requires_active_key(config: Config, keystore: KeyStore) -> None:
    with pytest.raises(ConfigError, match="keygen"):
        load_signer(config, keystore=keystore)
    rec = keystore.generate(passphrase=None, comment="t", now=FIXED_NOW)
    s = load_signer(
        config,
        key_id=rec.key_id,
        keystore=keystore,
        passphrase_source=PassphraseSource(allow_prompt=False),
    )
    assert s.key_id == rec.key_id

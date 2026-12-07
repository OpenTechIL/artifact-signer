from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sign_artifacts.config import Config, IdentityConfig, save_config
from sign_artifacts.formats.base import SignOptions
from sign_artifacts.keys import KeyStore, PassphraseSource
from sign_artifacts.pipeline import SignResult, sign_bytes
from sign_artifacts.signer import Signer
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import VerifyResult, verify_bytes

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
TEST_NAME = "Test Author"
TEST_EMAIL = "author@example.invalid"
TEST_PHONE = "000-000-0000"


@pytest.fixture(autouse=True)
def isolate_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Tests never touch the real ~/.config: HOME, XDG and SIGN_ARTIFACTS_HOME go to tmp."""
    fake_home = tmp_path / "fakehome"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("SIGN_ARTIFACTS_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SIGN_ARTIFACTS_PASSPHRASE", raising=False)
    yield


@pytest.fixture
def home(tmp_path: Path) -> Path:
    p = tmp_path / "home"
    p.mkdir(exist_ok=True)
    return p


@pytest.fixture
def fixed_now() -> datetime:
    return FIXED_NOW


@pytest.fixture
def config() -> Config:
    return Config(identity=IdentityConfig(name=TEST_NAME, email=TEST_EMAIL, phone=TEST_PHONE))


@pytest.fixture
def saved_config(home: Path, config: Config) -> Config:
    save_config(config, home / "config.toml")
    return config


@pytest.fixture
def keystore(home: Path) -> KeyStore:
    return KeyStore(home / "keys")


@pytest.fixture
def signer(keystore: KeyStore, fixed_now: datetime) -> Signer:
    rec = keystore.generate(passphrase=None, comment=f"{TEST_NAME} <{TEST_EMAIL}>", now=fixed_now)
    return keystore.load_signer(rec.key_id, PassphraseSource(allow_prompt=False))


@pytest.fixture
def other_signer(tmp_path: Path, fixed_now: datetime) -> Signer:
    ks = KeyStore(tmp_path / "other-keys")
    rec = ks.generate(passphrase=None, comment="Other <other@example.invalid>", now=fixed_now)
    return ks.load_signer(rec.key_id, PassphraseSource(allow_prompt=False))


@pytest.fixture
def trust(signer: Signer) -> TrustStore:
    return TrustStore([TrustedKey(signer.key_id, signer.public_raw, TEST_NAME, TEST_EMAIL)])


SignFn = Callable[..., SignResult]
VerifyFn = Callable[..., VerifyResult]


@pytest.fixture
def do_sign(config: Config, signer: Signer, fixed_now: datetime) -> SignFn:
    def _sign(data: bytes, name: str, **opts: Any) -> SignResult:
        cfg = opts.pop("config", config)
        s = opts.pop("signer", signer)
        return sign_bytes(
            data, name, config=cfg, signer=s, options=SignOptions(**opts), now=fixed_now
        )

    return _sign


@pytest.fixture
def do_verify(trust: TrustStore) -> VerifyFn:
    def _verify(
        data: bytes, name: str, sidecar: bytes | None = None, trust_store: TrustStore | None = None
    ) -> VerifyResult:
        return verify_bytes(data, name, trust=trust_store or trust, sidecar=sidecar)

    return _verify

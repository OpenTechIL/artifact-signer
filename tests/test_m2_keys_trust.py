"""M2: keys, signer, trust store, rotation, revocation, CLI key commands."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from sign_artifacts.cli import cli
from sign_artifacts.errors import KeyPermissionError, KeyStoreError, PassphraseError
from sign_artifacts.keys import (
    KeyStore,
    PassphraseSource,
    key_id_for,
    openssh_public_line,
    parse_openssh_public,
    ssh_fingerprint,
)
from sign_artifacts.trust import TrustedKey, TrustStore, parse_key_source

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_key_id_vector() -> None:
    raw = bytes(range(32))
    # sha256(00..1f) = 630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd
    assert key_id_for(raw) == "ed25519:630dcd2966c43366"
    with pytest.raises(KeyStoreError):
        key_id_for(b"short")


def test_openssh_roundtrip() -> None:
    raw = bytes(range(32))
    line = openssh_public_line(raw, "A B <a@b.c>")
    assert parse_openssh_public(line) == (raw, "A B <a@b.c>")
    for bad in ("ssh-rsa AAAA", "ssh-ed25519 !!!", "ssh-ed25519 AAAA"):
        with pytest.raises(KeyStoreError):
            parse_openssh_public(bad)


def test_generate_encrypted(keystore: KeyStore, tmp_path: Path) -> None:
    rec = keystore.generate(passphrase=b"correct horse", comment="T <t@e.x>", now=NOW)
    kfile = keystore.root / (rec.key_id.split(":")[1] + ".key")
    assert (kfile.stat().st_mode & 0o777) == 0o600
    assert (keystore.root.stat().st_mode & 0o777) == 0o700
    assert b"BEGIN OPENSSH PRIVATE KEY" in kfile.read_bytes()
    pw = tmp_path / "pw"
    pw.write_text("correct horse\n")
    pw.chmod(0o600)
    s = keystore.load_signer(rec.key_id, PassphraseSource(pw))
    assert s.key_id == rec.key_id and "PRIVATE" not in repr(s)
    pw.write_text("wrong\n")
    pw.chmod(0o600)
    with pytest.raises(PassphraseError, match="wrong passphrase"):
        keystore.load_signer(rec.key_id, PassphraseSource(pw))
    with pytest.raises(PassphraseError):
        keystore.load_signer(rec.key_id, PassphraseSource(allow_prompt=False))


def test_passphrase_env(keystore: KeyStore, monkeypatch: pytest.MonkeyPatch) -> None:
    rec = keystore.generate(passphrase=b"envpw", comment="", now=NOW)
    monkeypatch.setenv("SIGN_ARTIFACTS_PASSPHRASE", "envpw")
    assert keystore.load_signer(rec.key_id, PassphraseSource(allow_prompt=False)).key_id


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_permission_check(keystore: KeyStore) -> None:
    rec = keystore.generate(passphrase=None, comment="", now=NOW)
    kfile = keystore.root / (rec.key_id.split(":")[1] + ".key")
    kfile.chmod(0o644)
    with pytest.raises(KeyPermissionError, match="too open"):
        keystore.load_signer(rec.key_id, PassphraseSource(allow_prompt=False))


def test_rotate_and_revoke(keystore: KeyStore) -> None:
    a = keystore.generate(passphrase=None, comment="", now=NOW)
    later = NOW + timedelta(days=30)
    old, new = keystore.rotate(a.key_id, passphrase=None, comment="", now=later)
    assert old.valid_to == later and old.status == "retired" and new.status == "active"
    with pytest.raises(KeyStoreError, match="retired"):
        keystore.load_signer(old.key_id, PassphraseSource(allow_prompt=False))
    rv = keystore.revoke(new.key_id, reason="laptop stolen", now=later)
    assert rv.revoked and rv.reason == "laptop stolen" and rv.status == "revoked"
    with pytest.raises(KeyStoreError, match="revoked"):
        keystore.load_signer(new.key_id, PassphraseSource(allow_prompt=False))
    assert [r.key_id for r in keystore.list()] == [a.key_id, new.key_id]
    with pytest.raises(KeyStoreError):
        keystore.get("ed25519:0000000000000000")


def test_import_private(keystore: KeyStore, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    k = Ed25519PrivateKey.generate()
    p = tmp_path / "id_ed25519"
    p.write_bytes(
        k.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    rec = keystore.import_private(
        p, PassphraseSource(allow_prompt=False), comment="x", now=NOW, store_passphrase=b"pw"
    )
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert rec.key_id == key_id_for(raw)


def test_trust_store_roundtrip(home: Path) -> None:
    raw = bytes(range(32))
    k = TrustedKey(key_id_for(raw), raw, "Test Author", "author@example.invalid", NOW, None, False)
    st = TrustStore([k], path=home / "trusted_keys.json")
    st.save()
    loaded = TrustStore.load(home / "trusted_keys.json")
    assert loaded.get(k.key_id) == k
    assert TrustStore.load(home / "missing.json").keys() == []
    loaded.remove(k.key_id)
    with pytest.raises(KeyStoreError):
        loaded.remove(k.key_id)


def test_import_rejects_mismatched_key_id(tmp_path: Path) -> None:
    raw = bytes(range(32))
    doc = {
        "v": 1,
        "type": "sign-artifacts/keys",
        "keys": [
            {
                "key_id": "ed25519:0000000000000000",
                "alg": "ed25519",
                "pubkey": openssh_public_line(raw),
            }
        ],
    }
    p = tmp_path / "keys.json"
    p.write_text(json.dumps(doc))
    with pytest.raises(KeyStoreError, match="does not match"):
        parse_key_source(p)


def test_key_sources(tmp_path: Path) -> None:
    raw = bytes(range(32))
    line = openssh_public_line(raw, "Test Author <author@example.invalid>")
    [k] = parse_key_source(line)
    assert k.name == "Test Author" and k.email == "author@example.invalid"
    p = tmp_path / "k.pub"
    p.write_text(line + "\n")
    assert parse_key_source(p)[0].key_id == k.key_id
    with pytest.raises(KeyStoreError):
        parse_key_source(tmp_path / "missing.pub")


@pytest.mark.oracle
@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")
def test_fingerprint_matches_ssh_keygen(keystore: KeyStore) -> None:
    rec = keystore.generate(passphrase=None, comment="t", now=NOW)
    pub = keystore.root / (rec.key_id.split(":")[1] + ".pub")
    out = subprocess.run(
        ["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True, check=True
    ).stdout
    assert out.split()[1] == ssh_fingerprint(rec.public_raw) == rec.fingerprint


def _init(r: CliRunner) -> None:
    res = r.invoke(cli, ["init", "--name", "Test Author", "--email", "author@example.invalid"])
    assert res.exit_code == 0, res.output


def test_cli_keygen_flow(home: Path, tmp_path: Path) -> None:
    r = CliRunner()
    _init(r)
    res = r.invoke(cli, ["keygen"])  # no TTY, no passphrase source
    assert res.exit_code == 5 and "passphrase" in res.output
    pw = tmp_path / "pw"
    pw.write_text("s3cret\n")
    pw.chmod(0o600)
    res = r.invoke(cli, ["keygen", "--passphrase-file", str(pw)])
    assert res.exit_code == 0, res.output
    assert "Fingerprint: SHA256:" in res.output
    kid1 = res.output.split("Key-Id:")[1].split()[0]
    res = r.invoke(cli, ["keygen", "--passphrase-file", str(pw)])
    assert res.exit_code == 5 and "--force" in res.output
    res = r.invoke(cli, ["keygen", "--force", "--passphrase-file", str(pw)])
    assert res.exit_code == 0 and f"Retired {kid1}" in res.output
    kid2 = res.output.split("Key-Id:")[1].split()[0]
    res = r.invoke(cli, ["key", "list"])
    assert kid1 in res.output and "retired" in res.output and f"* {kid2}" in res.output
    trust = json.loads((home / "trusted_keys.json").read_text())
    assert {k["key_id"] for k in trust["keys"]} == {kid1, kid2}
    res = r.invoke(cli, ["export-pubkey"])
    assert res.exit_code == 0 and res.stdout.startswith("ssh-ed25519 ")
    out = tmp_path / "keys.json"
    res = r.invoke(cli, ["export-pubkey", "--format", "json", "-o", str(out)])
    assert res.exit_code == 0
    doc = json.loads(out.read_text())
    assert doc["owner"] == {"name": "Test Author", "email": "author@example.invalid"}
    assert len(doc["keys"]) == 2
    # export → import is the identity transform
    assert {k.key_id for k in parse_key_source(out)} == {kid1, kid2}
    res = r.invoke(cli, ["key", "revoke", kid2, "--reason", "test"])
    assert res.exit_code == 0 and "keygen" in res.output
    res = r.invoke(cli, ["--json", "key", "list"])
    assert '"revoked"' in res.output
    # nothing secret on stdout
    assert "PRIVATE" not in res.output


def test_cli_trust_commands(home: Path, tmp_path: Path) -> None:
    r = CliRunner()
    raw = bytes(range(32))
    line = openssh_public_line(raw, "Friend <friend@example.invalid>")
    res = r.invoke(cli, ["trust", "add", line, "--name", "Friend"])
    assert res.exit_code == 0 and key_id_for(raw) in res.output
    res = r.invoke(cli, ["trust", "list"])
    assert "Friend" in res.output
    res = r.invoke(cli, ["--json", "trust", "list"])
    assert key_id_for(raw) in res.output
    res = r.invoke(cli, ["trust", "remove", key_id_for(raw)])
    assert res.exit_code == 0
    res = r.invoke(cli, ["trust", "remove", key_id_for(raw)])
    assert res.exit_code == 5
    res = r.invoke(cli, ["trust", "list"])
    assert "empty" in res.output


def test_cli_key_import(home: Path, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    r = CliRunner()
    _init(r)
    p = tmp_path / "id_ed25519"
    p.write_bytes(
        Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    res = r.invoke(cli, ["key", "import", str(p), "--no-passphrase"])
    assert res.exit_code == 0, res.output
    assert "Imported ed25519:" in res.output

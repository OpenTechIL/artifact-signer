"""M3: statement, armor, verify core, sidecar, pipeline, CLI exit codes."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from sign_artifacts import armor
from sign_artifacts.cli import cli
from sign_artifacts.errors import MalformedSignature, MultipleSignatures, UnsupportedInput
from sign_artifacts.statement import (
    DOMAIN,
    Statement,
    b64url_decode,
    b64url_encode,
    decode_token,
    encode_token,
    signing_input,
)
from sign_artifacts.trust import TrustedKey, TrustStore
from sign_artifacts.verify import Reason, Status

from .conftest import FIXED_NOW, SignFn, VerifyFn


def _stmt(**kw: object) -> Statement:
    base = dict(
        key_id="ed25519:0123456789abcdef",
        pubkey=b64url_encode(bytes(32)),
        signer={"name": "T", "email": "t@e.x"},
        notice="© 2026 T.",
        license="x",
        created="2026-01-02T03:04:05Z",
        format="text",
        canon="text/v1",
        content_hash="0" * 64,
        content_length=1,
        filename="f.txt",
        tool="t/1",
    )
    base.update(kw)
    return Statement(**base)  # type: ignore[arg-type]


def test_statement_roundtrip_and_canonical() -> None:
    st = _stmt(license_url="https://x")
    raw = st.to_bytes()
    assert (
        raw
        == json.dumps(
            json.loads(raw), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    )
    assert Statement.parse(raw) == st
    assert b"license_url" not in _stmt().to_bytes() and b'"ext":' not in _stmt().to_bytes()
    assert signing_input(raw) == DOMAIN + raw


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(extra=1),
        lambda d: d.update(v=2),
        lambda d: d.update(v=True),
        lambda d: d.update(content_length=1.5),
        lambda d: d.update(alg="rsa"),
        lambda d: d.update(key_id="ed25519:XYZ"),
        lambda d: d.update(created="2026-01-02 03:04:05"),
        lambda d: d.update(content_hash="abc"),
        lambda d: d.update(format="gif"),
        lambda d: d.pop("notice"),
        lambda d: d["signer"].pop("email"),
        lambda d: d["signer"].update(evil="x"),
        lambda d: d.update(pubkey="AAAA"),
    ],
)
def test_statement_rejects(mutate: object) -> None:
    d = json.loads(_stmt().to_bytes())
    mutate(d)  # type: ignore[operator]
    with pytest.raises(MalformedSignature):
        Statement.parse(json.dumps(d).encode())


def test_statement_rejects_duplicates_and_floats() -> None:
    raw = _stmt().to_bytes()
    with pytest.raises(MalformedSignature, match="duplicate"):
        Statement.parse(raw[:-1] + b',"v":1}')
    with pytest.raises(MalformedSignature):
        Statement.parse(raw.replace(b'"content_length":1', b'"content_length":1.0'))
    with pytest.raises(MalformedSignature):
        Statement.parse(b"\xff")
    with pytest.raises(MalformedSignature):
        Statement.parse(b"[]")
    with pytest.raises(MalformedSignature):
        Statement.parse(b"{" + b" " * 20000 + b"}")


def test_ext_is_allowed_and_ignored() -> None:
    st = _stmt(ext={"pixels_sha256": "ab"})
    assert Statement.parse(st.to_bytes()).ext == {"pixels_sha256": "ab"}


def test_token_codec() -> None:
    raw, sig = b'{"a":1}', bytes(64)
    tok = encode_token(raw, sig)
    assert tok.startswith("sa1.") and tok.isascii()
    assert decode_token(tok) == (raw, sig)
    assert decode_token(tok + "." + b64url_encode(b"tsa-evidence")) == (raw, sig)
    for bad in [
        "sa2." + tok[4:],
        tok + ".x.y",
        "sa1." + "A" * 5 + "." + b64url_encode(sig),
        encode_token(raw, bytes(63)),
        tok + "=",
        "sa1.." + b64url_encode(sig),
        "sa1." + "A" * 40000,
    ]:
        with pytest.raises(MalformedSignature):
            decode_token(bad)
    with pytest.raises(MalformedSignature):
        b64url_decode("AB=")


def test_armor_roundtrip() -> None:
    raw, sig = b"x" * 200, bytes(range(64))
    fields = armor.ArmorFields("1", "T <t@e.x>", "ed25519:0123456789abcdef", "2026-01-02T03:04:05Z")
    data = armor.render_sidecar(statement=raw, sig=sig, fields=fields)
    tok, f = armor.parse_sidecar(data)
    assert decode_token(tok) == (raw, sig)
    assert f["Signer"] == "T <t@e.x>"
    assert all(len(x) <= 65 for x in data.decode().splitlines() if x.startswith(" "))
    with pytest.raises(MultipleSignatures):
        armor.parse_sidecar(data + data)
    with pytest.raises(MalformedSignature):
        armor.parse_sidecar(data.replace(b"Signature:", b"Sig:"))
    with pytest.raises(MalformedSignature):
        armor.parse_sidecar(data.replace(b"Key-Id", b"Kid"))
    with pytest.raises(MalformedSignature):
        armor.parse_sidecar(b"\xff\xfe")


# --- sidecar-only vertical slice --------------------------------------------------------

BIN = b"PK\x03\x04 some zip-ish bytes \x00\x01\x02"


def test_sidecar_only_roundtrip(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(BIN, "data.zip", sidecar_only=True)
    assert res.output is None and res.sidecar is not None
    assert res.statement.format == "binary" and res.statement.canon == "detached/v1"
    r = do_verify(BIN, "data.zip", sidecar=res.sidecar)
    assert r.status is Status.VALID and r.container == "sidecar"
    assert "not authorship" in r.detail


def test_sidecar_only_tamper_matrix(
    do_sign: SignFn, do_verify: VerifyFn, other_signer: object, signer: object
) -> None:
    res = do_sign(BIN, "data.zip", sidecar_only=True)
    sc = res.sidecar
    assert sc is not None
    assert do_verify(BIN + b"x", "data.zip", sc).reason is Reason.HASH_MISMATCH
    assert do_verify(BIN, "data.zip").status is Status.UNSIGNED
    bad_sig = sc.replace(b"Signer: Test Author", b"Signer: Evil Author")
    assert do_verify(BIN, "data.zip", bad_sig).reason is Reason.HEADER_MISMATCH
    # Flip one character inside the statement base64.
    lines = sc.decode().split("\n")
    idx = lines.index("Statement:") + 2
    ch = lines[idx][5]
    lines[idx] = lines[idx][:5] + ("A" if ch != "A" else "B") + lines[idx][6:]
    r = do_verify(BIN, "data.zip", "\n".join(lines).encode())
    assert r.status is Status.INVALID and r.reason in (Reason.BAD_SIGNATURE, Reason.MALFORMED)
    r = do_verify(BIN, "data.zip", sc + sc)
    assert r.reason is Reason.MULTIPLE_SIGNATURES


def test_unknown_key_and_embedded_consistency(
    do_sign: SignFn, do_verify: VerifyFn, other_signer: object
) -> None:
    res = do_sign(BIN, "data.zip", sidecar_only=True)
    other = TrustStore([TrustedKey(other_signer.key_id, other_signer.public_raw)])  # type: ignore[attr-defined]
    r = do_verify(BIN, "data.zip", res.sidecar, trust_store=other)
    assert r.status is Status.UNKNOWN_KEY and r.embedded_key_consistent is True


def test_key_status_rules(do_sign: SignFn, do_verify: VerifyFn, signer: object) -> None:
    res = do_sign(BIN, "data.zip", sidecar_only=True)
    base = TrustedKey(
        signer.key_id,
        signer.public_raw,
        "Test Author",  # type: ignore[attr-defined]
        "author@example.invalid",
        FIXED_NOW - timedelta(days=1),
    )
    revoked = TrustStore([replace(base, revoked=True, reason="stolen")])
    assert do_verify(BIN, "d.zip", res.sidecar, revoked).reason is Reason.KEY_REVOKED
    retired_ok = TrustStore([replace(base, valid_to=FIXED_NOW)])
    assert do_verify(BIN, "d.zip", res.sidecar, retired_ok).status is Status.VALID
    retired_before = TrustStore([replace(base, valid_to=FIXED_NOW - timedelta(seconds=1))])
    assert do_verify(BIN, "d.zip", res.sidecar, retired_before).reason is Reason.KEY_EXPIRED
    early = TrustStore([replace(base, valid_from=FIXED_NOW + timedelta(days=1))])
    r = do_verify(BIN, "d.zip", res.sidecar, early)
    assert r.status is Status.VALID and any("valid_from" in w for w in r.warnings)
    renamed = TrustStore([replace(base, name="Someone Else")])
    r = do_verify(BIN, "d.zip", res.sidecar, renamed)
    assert r.status is Status.VALID and any("differs" in w for w in r.warnings)
    # Substitute a different trusted pubkey under the same key_id → BAD_SIGNATURE.
    forged = TrustStore([replace(base, public_raw=bytes(32))])
    assert do_verify(BIN, "d.zip", res.sidecar, forged).reason is Reason.BAD_SIGNATURE


def test_format_mismatch_on_sidecar(do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(b"hello\n", "a.txt", sidecar_only=True)
    assert res.statement.format == "text"
    r = do_verify(b"hello\n", "a.bin", res.sidecar)
    assert r.reason is Reason.FORMAT_MISMATCH


def test_unsupported_without_sidecar_only(do_sign: SignFn) -> None:
    with pytest.raises(UnsupportedInput, match="--sidecar-only"):
        do_sign(BIN, "data.zip")
    res = do_sign(b'{"a": 1}', "x.json")  # AD-13: automatic sidecar-only
    assert res.output is None and res.sidecar is not None and res.auto_sidecar
    assert any("notice not embedded" in w for w in res.warnings)


# --- CLI end to end -----------------------------------------------------------------------


def _setup_cli(tmp_path: Path) -> CliRunner:
    r = CliRunner()
    assert (
        r.invoke(
            cli,
            [
                "init",
                "--name",
                "Test Author",
                "--email",
                "author@example.invalid",
                "--phone",
                "000-000-0000",
            ],
        ).exit_code
        == 0
    )
    assert r.invoke(cli, ["keygen", "--no-passphrase"]).exit_code == 0
    return r


def test_cli_exit_codes(tmp_path: Path) -> None:
    r = _setup_cli(tmp_path)
    f = tmp_path / "data.zip"
    f.write_bytes(BIN)
    res = r.invoke(cli, ["sign", str(f)])
    assert res.exit_code == 5 and "--sidecar-only" in res.output
    assert not (tmp_path / "data.signed.zip").exists()
    res = r.invoke(cli, ["sign", "--sidecar-only", str(f)])
    assert res.exit_code == 0, res.output
    sig = tmp_path / "data.zip.sig"
    assert sig.exists() and f.read_bytes() == BIN
    res = r.invoke(cli, ["sign", "--sidecar-only", str(f)])
    assert res.exit_code == 5 and "--force" in res.output
    assert r.invoke(cli, ["verify", str(f)]).exit_code == 0
    res = r.invoke(cli, ["--json", "verify", str(f)])
    doc = json.loads(res.stdout)
    assert doc["status"] == "VALID" and doc["key_id"].startswith("ed25519:")
    assert doc["created"] and doc["fingerprint"].startswith("SHA256:")
    plain = tmp_path / "plain.zip"
    plain.write_bytes(b"nothing")
    assert r.invoke(cli, ["verify", str(plain)]).exit_code == 3
    f.write_bytes(BIN + b"!")
    res = r.invoke(cli, ["verify", str(f)])
    assert res.exit_code == 1 and "INVALID (MODIFIED)" in res.output and "re-save" in res.output
    # most severe wins: INVALID (1) beats UNSIGNED (3)
    assert r.invoke(cli, ["verify", str(f), str(plain)]).exit_code == 1
    # third-party verification with --pubkey only
    f.write_bytes(BIN)
    pub = tmp_path / "me.pub"
    assert r.invoke(cli, ["export-pubkey", "-o", str(pub)]).exit_code == 0
    other = tmp_path / "other.pub"
    other.write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA x\n"
    )
    assert r.invoke(cli, ["verify", "--pubkey", str(pub), str(f)]).exit_code == 0
    res = r.invoke(cli, ["verify", "--pubkey", str(other), str(f)])
    assert res.exit_code == 4 and "UNTRUSTED KEY" in res.output and "trust add" in res.output
    assert r.invoke(cli, ["verify", "--sig", str(sig), str(f), str(plain)]).exit_code == 2
    assert r.invoke(cli, ["verify", "--pubkey", "/nonexistent", str(f)]).exit_code == 5

"""M9: inspect, multi-file sign/verify, --json, code comment styles, secrets policy."""

from __future__ import annotations

import base64
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from click.testing import CliRunner

from sign_artifacts.cli import cli
from sign_artifacts.formats.comment_styles import BY_EXT
from sign_artifacts.inspect import inspect_file
from sign_artifacts.trust import TrustStore
from sign_artifacts.verify import Status

from . import fixtures as fx
from .conftest import SignFn, VerifyFn

CODE = {
    ".py": b"import os\nprint(os.name)\n",
    ".sh": b"#!/bin/sh\necho hi\n",
    ".yaml": b"key: value\n",
    ".toml": b"a = 1\n",
    ".js": b"console.log(1);\n",
    ".ts": b"const x: number = 1;\n",
    ".go": b"package main\n",
    ".rs": b"fn main() {}\n",
    ".c": b"int main(void){return 0;}\n",
    ".sql": b"SELECT 1;\n",
    ".lua": b"print(1)\n",
    ".css": b"body { color: red; }\n",
    ".html": b"<!DOCTYPE html>\n<html><body>hi</body></html>\n",
    ".xml": b'<?xml version="1.0" encoding="UTF-8"?>\n<root><a>1</a></root>\n',
    ".svg": b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>\n',
}


@pytest.mark.parametrize("ext", sorted(CODE))
def test_code_styles_roundtrip(ext: str, do_sign: SignFn, do_verify: VerifyFn) -> None:
    res = do_sign(CODE[ext], f"f{ext}")
    assert res.output is not None
    assert do_verify(res.output, f"f{ext}").status is Status.VALID
    text = res.output.decode()
    style = BY_EXT[ext]
    assert f"{style.prefix}-----BEGIN SIGN-ARTIFACTS SIGNATURE-----" in text.splitlines()
    for line in CODE[ext].decode().splitlines():
        assert line in text
    if ext in (".xml", ".svg"):
        root = ET.fromstring(res.output)  # still well-formed XML
        assert root is not None
        assert text.startswith("<?xml") or text.startswith("<!--")
    if ext == ".xml":
        assert text.splitlines()[0].startswith("<?xml")
        assert text.splitlines()[1] == "<!--"
    if ext == ".sh":
        assert text.startswith("#!/bin/sh\n# © 2026 Test Author.")
    # tampering the code body breaks it
    i = res.output.index(CODE[ext][:5])
    assert do_verify(fx.flip_byte(res.output, i + 1), f"f{ext}").status is Status.INVALID


def test_python_signed_file_still_runs(do_sign: SignFn, tmp_path: Path) -> None:
    import subprocess
    import sys

    res = do_sign(b"print('ok')\n", "s.py")
    assert res.output is not None
    p = tmp_path / "s.py"
    p.write_bytes(res.output)
    out = subprocess.run([sys.executable, str(p)], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "ok"


def test_inspect_every_format(tmp_path: Path, do_sign: SignFn, trust: TrustStore) -> None:
    cases = {
        "a.txt": b"hello\n",
        "a.md": b"# hi\n",
        "a.png": fx.make_png(),
        "a.jpg": fx.make_jpeg(),
        "a.pdf": fx.make_pdf(),
        "a.webp": fx.make_webp(),
    }
    for name, data in cases.items():
        res = do_sign(data, name)
        assert res.output is not None
        p = tmp_path / name
        p.write_bytes(res.output)
        if res.sidecar:
            (tmp_path / (name + ".sig")).write_bytes(res.sidecar)
        rep = inspect_file(p, trust=trust)
        assert rep.statement is not None, (name, rep.errors)
        assert rep.statement["signer"]["name"] == "Test Author"
        assert rep.statement["notice"] == "© 2026 Test Author. All rights reserved."
        assert rep.key_trusted is True
        txt = rep.render()
        assert "Test Author" in txt and "claimed by signer" in txt and "verify" in txt
        blob = json.dumps(rep.to_json(), ensure_ascii=False)
        assert "Test Author" in blob
        assert rep.container == ("sidecar" if name.endswith(".webp") else "embedded")
    rep = inspect_file(tmp_path / "a.png", trust=TrustStore())
    assert rep.key_trusted is False and "NOT in your trust store" in rep.render()
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"\x00\x01")
    assert inspect_file(plain, trust=trust).container is None


def _setup(tmp_path: Path) -> CliRunner:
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


def test_cli_multi_file(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    a, b = tmp_path / "notes.md", tmp_path / "readme.txt"
    a.write_bytes(b"# notes\n")
    b.write_bytes(b"readme\n")
    png = tmp_path / "photo.png"
    png.write_bytes(fx.make_png())
    out = tmp_path / "signed"
    res = r.invoke(cli, ["sign", str(a), str(b), str(png), "--out-dir", str(out)])
    assert res.exit_code == 0, res.output
    assert "3 signed, 0 failed" in res.output
    files = sorted(p.name for p in out.iterdir())
    assert files == ["notes.signed.md", "photo.signed.png", "readme.signed.txt"]
    res = r.invoke(cli, ["verify", *[str(p) for p in out.iterdir()]])
    assert res.exit_code == 0 and res.output.count("VALID") >= 3
    res = r.invoke(cli, ["--json", "verify", *[str(p) for p in out.iterdir()]])
    doc = json.loads(res.stdout)
    assert [d["status"] for d in doc] == ["VALID"] * 3
    res = r.invoke(cli, ["sign", str(a), str(b), "-o", str(tmp_path / "x.md")])
    assert res.exit_code == 2
    res = r.invoke(cli, ["sign", str(a), "--out-dir", str(out)])
    assert res.exit_code == 5 and "--force" in res.output
    assert r.invoke(cli, ["sign", str(a), "--out-dir", str(out), "--force"]).exit_code == 0
    res = r.invoke(cli, ["--json", "sign", str(a), "--dry-run", "-o", str(tmp_path / "dry.md")])
    assert (
        res.exit_code == 0 and json.loads(res.stdout)["dry_run"] is True
    )  # QA-11: object for one file
    assert not (tmp_path / "dry.md").exists()
    res = r.invoke(cli, ["sign", str(a), "-o", str(a)])
    assert res.exit_code == 5 and "--in-place" in res.output
    res = r.invoke(cli, ["sign", str(a), "-o", str(tmp_path / "x.txt")])
    assert res.exit_code == 5 and "extension" in res.output
    res = r.invoke(cli, ["sign", str(a), "--in-place"])
    assert res.exit_code == 0 and b"BEGIN SIGN-ARTIFACTS" in a.read_bytes()
    assert r.invoke(cli, ["verify", str(a)]).exit_code == 0
    # partial failure: one unsupported file
    z = tmp_path / "x.zip"
    z.write_bytes(b"PK..")
    res = r.invoke(cli, ["sign", str(b), str(z), "--force"])
    assert res.exit_code == 5 and "1 signed, 1 failed" in res.output
    assert not (tmp_path / "x.signed.zip").exists()
    res = r.invoke(cli, ["inspect", str(out / "photo.signed.png")])
    assert res.exit_code == 0 and "Test Author" in res.output
    res = r.invoke(cli, ["--json", "inspect", str(out / "photo.signed.png")])
    assert json.loads(res.stdout)["container"] == "embedded"
    res = r.invoke(cli, ["sign", str(b), "--detached", "--sidecar-only"])
    assert res.exit_code == 2


def test_cli_sign_flags(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    jpg = tmp_path / "p.jpg"
    jpg.write_bytes(fx.make_jpeg())
    res = r.invoke(
        cli,
        [
            "sign",
            str(jpg),
            "--include-phone",
            "--license",
            "CC-BY-4.0",
            "--keep-exif",
            "--jpeg-quality",
            "90",
        ],
    )
    assert res.exit_code == 0, res.output
    out = tmp_path / "p.signed.jpg"
    assert b"000-000-0000" in out.read_bytes()
    res = r.invoke(cli, ["--json", "verify", str(out)])
    doc = json.loads(res.stdout)
    assert doc["license"] == "CC-BY-4.0" and doc["signer"]["phone"] == "000-000-0000"
    res = r.invoke(cli, ["sign", str(out), "-o", str(tmp_path / "p2.jpg")])
    assert res.exit_code == 0, res.output
    assert "re-signed" in res.output and "previous signature: VALID" in res.output
    res = r.invoke(cli, ["sign", "--license", "nope", str(jpg), "--force"])
    assert res.exit_code == 5


def test_secrets_never_in_outputs(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization

    r = _setup(tmp_path)
    keyfile = next((tmp_path / "home" / "keys").glob("*.key"))
    pem = keyfile.read_bytes()
    priv = serialization.load_ssh_private_key(pem, password=None)
    seed = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    pem_body = b"".join(pem.splitlines()[1:-1])
    needles = [
        seed,
        base64.b64encode(seed),
        base64.urlsafe_b64encode(seed).rstrip(b"="),
        pem_body[:40],
        seed.hex().encode(),
    ]
    inputs = {
        "a.txt": b"x\n",
        "b.png": fx.make_png(),
        "c.jpg": fx.make_jpeg(),
        "d.pdf": fx.make_pdf(),
        "e.webp": fx.make_webp(),
        "f.zip": b"zip",
    }
    outputs: list[bytes] = []
    for name, data in inputs.items():
        (tmp_path / name).write_bytes(data)
        args = ["sign", str(tmp_path / name)] + (
            ["--sidecar-only"] if name.endswith(".zip") else []
        )
        res = r.invoke(cli, args)
        assert res.exit_code == 0, res.output
        outputs.append(res.output.encode())
    for p in tmp_path.iterdir():
        if p.is_file() and (".signed." in p.name or p.suffix == ".sig"):
            outputs.append(p.read_bytes())
    for cmd in (
        ["key", "list"],
        ["export-pubkey"],
        ["export-pubkey", "--format", "json"],
        ["config", "show"],
        ["--json", "verify", str(tmp_path / "b.signed.png")],
    ):
        outputs.append(r.invoke(cli, cmd).output.encode())
    for blob in outputs:
        for n in needles:
            assert n not in blob


def test_cli_rotation_revocation_and_encrypted_key(tmp_path: Path) -> None:
    import shutil
    import subprocess

    r = CliRunner()
    assert (
        r.invoke(
            cli, ["init", "--name", "Test Author", "--email", "author@example.invalid"]
        ).exit_code
        == 0
    )
    pw = tmp_path / "pw"
    pw.write_text("s3cret\n")
    pw.chmod(0o600)
    assert r.invoke(cli, ["keygen", "--passphrase-file", str(pw)]).exit_code == 0
    f = tmp_path / "old.txt"
    f.write_bytes(b"old work\n")
    res = r.invoke(cli, ["sign", str(f)])  # encrypted key, no passphrase source
    assert res.exit_code == 5 and "passphrase" in res.output
    pw_bad = tmp_path / "bad"
    pw_bad.write_text("nope\n")
    pw_bad.chmod(0o600)
    assert r.invoke(cli, ["sign", str(f), "--passphrase-file", str(pw_bad)]).exit_code == 5
    assert r.invoke(cli, ["sign", str(f), "--passphrase-file", str(pw)]).exit_code == 0
    signed_old = tmp_path / "old.signed.txt"
    keys_json = tmp_path / "keys.json"
    assert r.invoke(cli, ["keygen", "--force", "--passphrase-file", str(pw)]).exit_code == 0
    # Rotation: the retired key still verifies files signed before it was retired.
    assert r.invoke(cli, ["verify", str(signed_old)]).exit_code == 0
    assert r.invoke(cli, ["export-pubkey", "--format", "json", "-o", str(keys_json)]).exit_code == 0
    assert r.invoke(cli, ["verify", "--pubkey", str(keys_json), str(signed_old)]).exit_code == 0
    pub = tmp_path / "me.pub"
    assert r.invoke(cli, ["export-pubkey", "-o", str(pub)]).exit_code == 0
    if shutil.which("ssh-keygen"):
        out = subprocess.run(
            ["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True, check=True
        ).stdout
        listing = r.invoke(cli, ["key", "list"]).output
        assert out.split()[1] in listing
    old_kid = json.loads(r.invoke(cli, ["--json", "inspect", str(signed_old)]).stdout)["statement"][
        "key_id"
    ]
    assert json.loads(keys_json.read_text())["keys"][0]["key_id"] == old_kid
    assert r.invoke(cli, ["key", "revoke", old_kid, "--reason", "test"]).exit_code == 0
    res = r.invoke(cli, ["verify", str(signed_old)])
    assert res.exit_code == 1 and "KEY_REVOKED" in res.output

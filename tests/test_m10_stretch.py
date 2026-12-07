"""M10 (stretch): signing log (FR-17), -r directories (FR-18), automatic sidecar via CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path

from click.testing import CliRunner

from sign_artifacts.cli import cli

from . import fixtures as fx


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


def test_signing_log_append_only(tmp_path: Path, home: Path) -> None:
    r = _setup(tmp_path)
    log = home / "signing-log.jsonl"
    a, b = tmp_path / "a.txt", tmp_path / "b.png"
    a.write_bytes(b"a\n")
    b.write_bytes(fx.make_png())
    assert r.invoke(cli, ["sign", str(a), "--include-phone"]).exit_code == 0
    first = log.read_bytes()
    lines = first.decode().splitlines()
    assert len(lines) == 1
    e = json.loads(lines[0])
    assert set(e) == {
        "ts",
        "input",
        "output",
        "sidecar",
        "format",
        "canon",
        "content_hash",
        "key_id",
        "license",
        "created",
        "token_sha256",
    }
    assert e["input"] == str(a.resolve()) and e["format"] == "text" and e["canon"] == "text/v1"
    assert "000-000-0000" not in first.decode()
    if os.name == "posix":
        assert (log.stat().st_mode & 0o777) == 0o600
    assert r.invoke(cli, ["sign", str(b)]).exit_code == 0
    after = log.read_bytes()
    assert after.startswith(first) and len(after.decode().splitlines()) == 2
    assert r.invoke(cli, ["sign", str(b), "--force", "--no-log"]).exit_code == 0
    assert log.read_bytes() == after
    assert r.invoke(cli, ["sign", str(b), "--force", "--dry-run"]).exit_code == 0
    assert log.read_bytes() == after


def test_recursive_directories(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    d = tmp_path / "work"
    (d / "sub").mkdir(parents=True)
    (d / "notes.md").write_bytes(b"# n\n")
    (d / "sub" / "pic.png").write_bytes(fx.make_png())
    (d / "sub" / "skip.bin").write_bytes(b"\x00\x01")
    (d / "old.signed.txt").write_bytes(b"already an output\n")
    (d / "x.txt.sig").write_bytes(b"sidecar")
    res = r.invoke(cli, ["sign", str(d)])
    assert res.exit_code == 5 and "-r" in res.output
    res = r.invoke(cli, ["sign", "-r", str(d)])
    assert res.exit_code == 0, res.output
    assert "2 signed, 0 failed" in res.output
    assert (d / "notes.signed.md").exists() and (d / "sub" / "pic.signed.png").exists()
    assert not (d / "old.signed.signed.txt").exists()
    res = r.invoke(cli, ["sign", "-r", str(d), "-o", str(tmp_path / "o.md")])
    assert res.exit_code == 2


def test_cli_auto_sidecar_json(tmp_path: Path) -> None:
    r = _setup(tmp_path)
    j = tmp_path / "data.json"
    j.write_bytes(b'{"a": 1}\n')
    res = r.invoke(cli, ["sign", str(j)])
    assert res.exit_code == 0, res.output
    assert "notice not embedded" in res.stderr
    assert (tmp_path / "data.json.sig").exists() and j.read_bytes() == b'{"a": 1}\n'
    assert r.invoke(cli, ["verify", str(j)]).exit_code == 0
    bad = tmp_path / "latin1.txt"
    bad.write_bytes("caf\xe9\n".encode("latin-1"))
    res = r.invoke(cli, ["sign", str(bad)])
    assert res.exit_code == 0 and (tmp_path / "latin1.txt.sig").exists()
    assert r.invoke(cli, ["verify", str(bad)]).exit_code == 0
    z = tmp_path / "x.zip"
    z.write_bytes(b"PK")
    assert r.invoke(cli, ["sign", str(z)]).exit_code == 5  # unknown binary: explicit flag needed

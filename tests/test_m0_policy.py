"""M0 + §7.5 policy tests: CLI boots, no owner PII in the tree, no GPL deps."""

from __future__ import annotations

import importlib.metadata as md
import re
import subprocess
import sys
from pathlib import Path

from click.testing import CliRunner

import sign_artifacts
from sign_artifacts.cli import cli

ROOT = Path(__file__).resolve().parents[1]
# Built by concatenation so this file does not match itself.
OWNER_NEEDLES = ["Koro" + "tkin", "it.is." + "yehuda", "813" + "-8891"]
RUNTIME_DEPS = ["cryptography", "bcrypt", "pillow", "pikepdf", "click", "tomli-w"]


def test_version_and_help() -> None:
    r = CliRunner().invoke(cli, ["--version"])
    assert r.exit_code == 0 and sign_artifacts.__version__ in r.output
    r = CliRunner().invoke(cli, ["--help"])
    flat = " ".join(r.output.split())
    assert r.exit_code == 0 and "verify" in flat and "does not prove authorship" in flat


def test_python_dash_m() -> None:
    r = subprocess.run(
        [sys.executable, "-m", "sign_artifacts", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 0 and "0.1.0" in r.stdout


def test_no_owner_pii_in_src_or_tests() -> None:
    hits = []
    # Author credit in LICENSE/pyproject/plugin manifests is fine; code, tests, examples, docs
    # and the skill must stay free of the owner's personal data.
    for base in ("src", "tests", "examples", "docs", "plugins/sign-artifacts/skills"):
        for p in (ROOT / base).rglob("*"):
            if (ROOT / "tests" / "files") in p.parents:
                continue  # the user's own artifacts, never read by tests
            if p.is_file() and p.suffix in {".py", ".toml", ".json", ".txt", ".md", ".sh", ".yml"}:
                text = p.read_text(encoding="utf-8", errors="replace")
                hits += [f"{p}: {n}" for n in OWNER_NEEDLES if n in text]
    assert hits == []


def test_runtime_dependency_licenses_are_not_gpl() -> None:
    bad = []
    for dep in RUNTIME_DEPS:
        meta = md.metadata(dep)
        lic = " ".join(
            filter(
                None,
                [meta.get("License", ""), meta.get("License-Expression", "")]
                + [c for c in meta.get_all("Classifier") or [] if "License" in c],
            )
        )
        if re.search(r"\bA?GPL\b|GNU (Affero |Lesser )?General Public", lic):
            bad.append(f"{dep}: {lic}")
    assert bad == []

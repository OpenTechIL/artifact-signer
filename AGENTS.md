# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Cursor, ...) working **on this
repository**. Humans: see [CONTRIBUTING.md](CONTRIBUTING.md). To *use* the tool from Claude,
see the plugin skill in `plugins/sign-artifacts/skills/sign/SKILL.md`.

## What this is

`sign-artifacts`: a Python 3.11+ CLI and library (managed with **uv**) that adds a visible
copyright notice + copyright metadata to files and signs them with Ed25519, plus `verify` and
`inspect`. Design reference: `docs/ARCHITECTURE.md` (section numbers and FR-/AD-/QA- ids in code
comments point there).

## Commands

```sh
uv sync                                          # install deps (.venv)
uv run pytest -q                                 # all tests (exiftool/qpdf tests skip if absent)
uv run pytest tests/test_m5_png.py -q            # one area
uv run ruff check src tests examples && uv run ruff format src tests examples
uv run mypy                                      # strict, src only
bash examples/quickstart.sh                      # end-to-end smoke test
```

Before you say a change is done, run ruff, mypy and pytest and report the real results.

## Hard rules

1. **Never touch the user's real signing setup.** Do not read, print, copy or modify
   `~/.config/sign-artifacts/` (especially `keys/`). For any manual run, use a throwaway home:
   `export SIGN_ARTIFACTS_HOME="$(mktemp -d)" SIGN_ARTIFACTS_PASSPHRASE=dev-only`.
2. **No personal data in `src/`, `tests/`, `examples/` or `docs/`.** Use `Jane Doe` /
   `Test Author`, `@example.org` / `@example.invalid`. `tests/test_m0_policy.py` enforces this.
3. `tests/files/` is git-ignored personal sample data. Never read it, never commit it, never
   use it in tests. Test inputs are generated in code (`tests/fixtures.py`).
4. Security invariants (see `docs/ARCHITECTURE.md` §0 and `docs/SECURITY_REVIEW.md`) are not
   negotiable: never trust the embedded public key; the signature covers everything a viewer
   sees; exactly one signature container per file; inputs are never modified without
   `--in-place`; escape file-derived text before printing; never log keys or passphrases.
5. Do not weaken or delete tests in `tests/test_security.py` or `tests/test_acceptance.py` to
   make a change pass. If behaviour must change, explain why in the PR.
6. Keep `cli.py` thin (parsing and output); logic goes in the library modules.
7. No new runtime dependency without a clear need; never GPL/AGPL (a test checks licenses).
8. User-facing wording must not claim a signature proves authorship or creation date.

## Conventions

- Python ≥ 3.11, full type hints (`mypy --strict`), ruff (line length 100). `from __future__
  import annotations` at the top of modules.
- Errors: raise the classes in `errors.py`; the CLI maps them to exit codes
  (0 VALID, 1 INVALID, 2 usage, 3 UNSIGNED, 4 UNTRUSTED KEY, 5 error).
- New format → `formats/<name>.py` implementing `FormatHandler` (`formats/base.py`), registered
  in `formats/__init__.py::_build()`, with sign/verify/tamper/re-sign/malformed-input tests.
- Behaviour changes → update `README.md`, `docs/ARCHITECTURE.md` and `CHANGELOG.md`
  (*Unreleased*).
- Version bumps touch `pyproject.toml`, `src/sign_artifacts/__init__.py`,
  `.claude-plugin/marketplace.json` and `plugins/sign-artifacts/.claude-plugin/plugin.json`
  together.

## Claude Code plugin

- Marketplace: `.claude-plugin/marketplace.json` → plugin `plugins/sign-artifacts/`
  (`.claude-plugin/plugin.json`, `skills/sign/SKILL.md`).
- Validate after editing: `claude plugin validate .` and `claude plugin validate plugins/sign-artifacts`.
- The skill must stay machine-independent: no absolute paths, no owner identity, no key ids.

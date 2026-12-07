# Contributing to sign-artifacts

Thanks for helping! Bug reports, docs fixes, new format handlers and reviews are all welcome.
By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

**Security issues:** do not open a public issue; follow [SECURITY.md](SECURITY.md).

## Set up

You need Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/). Optional: `exiftool` and `qpdf`
(some "oracle" tests use them and are skipped when missing).

```sh
git clone https://github.com/OpenTechIL/artifact-signer && cd artifact-signer
uv sync                      # creates .venv with runtime + dev dependencies
uv run sign-artifacts --help
bash examples/quickstart.sh  # end-to-end smoke test in a throwaway config home
```

**Never use your real key for development.** Point the tool at a throwaway home:

```sh
export SIGN_ARTIFACTS_HOME="$(mktemp -d)" SIGN_ARTIFACTS_PASSPHRASE=dev-only
uv run sign-artifacts init --name "Test Author" --email author@example.invalid
uv run sign-artifacts keygen
```

## Checks (CI runs all of these)

```sh
uv run ruff check src tests examples
uv run ruff format --check src tests examples   # `uv run ruff format ...` to fix
uv run mypy                                     # strict
uv run pytest --cov=sign_artifacts --cov-fail-under=80
```

## How to contribute

1. For anything bigger than a small fix, open an issue first so we can agree on the approach.
2. Fork, create a branch from `main` (`fix/pdf-footer-rotation`, `feat/tiff-handler`, ...).
3. Make the change **with tests**. Bug fixes start with a test that fails without the fix.
4. Update the README (user-visible behaviour), `docs/ARCHITECTURE.md` (design changes) and
   `CHANGELOG.md` under *Unreleased*.
5. Open a pull request and fill in the template.

Commit messages: short imperative subject (`Fix PDF footer on rotated pages`), with a body that
explains *why* when it isn't obvious.

## Project layout

```
src/sign_artifacts/
  cli.py            click commands: parsing and output only, no logic
  api.py            public library API (sign_file, verify_file, inspect_file, ...)
  pipeline.py       sign flow: strip old signature → notice → metadata → hash → sign → embed → self-verify → atomic write
  verify.py         verification and result reporting
  statement.py      the signed JSON statement; armor.py its text encoding
  keys.py, trust.py key store (encrypted OpenSSH Ed25519) and trust store (keys.json)
  config.py, notice.py, paths.py   config file, notice rendering, config dir resolution
  exif.py, xmp.py   metadata writers
  formats/          one handler per format (text, png, jpeg, webp, pdf) + sidecar
tests/              pytest; fixtures are generated in code (tests/fixtures.py), no binaries
docs/               ARCHITECTURE.md (design), SECURITY_REVIEW.md, config.example.toml
examples/           runnable examples
plugins/            Claude Code plugin (skill) — see .claude-plugin/marketplace.json
```

## Rules that keep the tool trustworthy

These are enforced by review and, where possible, by tests:

- **The embedded public key is never trusted.** Trust only comes from the trust store or `--pubkey`.
- **Everything a viewer sees is signed.** The signature covers the final file minus exactly one
  signature container. Zero containers = UNSIGNED, two or more = INVALID.
- **Inputs are never modified** unless `--in-place`. Outputs are written atomically.
- **No personal data in the source tree.** No real names, emails or phone numbers in `src/`,
  `tests/`, `examples/`, `docs/` or the skill (`tests/test_m0_policy.py` checks this). Use `example.org` / `example.invalid`.
- **Privacy defaults stay on:** the phone is only embedded with `--include-phone`; GPS and
  serials are stripped unless `--keep-exif`.
- **No GPL/AGPL runtime dependencies** (checked by a test). New dependencies need a reason in
  the PR.
- **Don't over-claim.** Output and docs must not say a signature proves authorship or creation
  date.
- **Never print or log key material or passphrases**, and escape any text taken from a file
  before printing it.

## Adding a file format

1. Add `src/sign_artifacts/formats/<name>.py` implementing the `FormatHandler` protocol in
   `formats/base.py` (detect, apply notice/metadata, embed/extract the container, canonical
   bytes for hashing).
2. Register it in `formats/__init__.py::_build()`.
3. Add tests: sign → verify VALID, any byte change → INVALID, re-sign replaces the old
   signature, inspect output, and malformed-input handling (no crash, bounded memory).
4. Document it in the README format table and in `docs/ARCHITECTURE.md`.

## Releasing (maintainers)

1. Bump the version in `pyproject.toml`, `src/sign_artifacts/__init__.py`,
   `.claude-plugin/marketplace.json` and `plugins/sign-artifacts/.claude-plugin/plugin.json`.
2. Move *Unreleased* in `CHANGELOG.md` to the new version.
3. Tag `vX.Y.Z` and create a GitHub release.

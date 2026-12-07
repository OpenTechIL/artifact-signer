# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Open-source project files: CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, AGENTS.md / CLAUDE.md,
  issue and pull-request templates.
- `examples/`: an end-to-end `quickstart.sh`, a Python API example and a CI verification workflow.
- The Claude Code skill now works on any machine: it finds the CLI (installed, local checkout via
  `$SIGN_ARTIFACTS_PROJECT`, or `uvx` from GitHub) and guides first-run setup.

### Removed
- Internal planning, research and QA documents from `docs/`.

## [0.1.0] - 2026-11-03

First release.

### Added
- **Formats:** text and Markdown; source code with comment-style header and footer; PNG and JPEG
  with an embedded signature; PDF with the signature appended as one incremental update; WebP,
  JSON, `.ipynb` and non-UTF-8 text with an automatic sidecar `.sig`; any other file type with
  `--sidecar-only`.
- **Notices:** `© {year} {name}. All rights reserved.` plus an extended statement for text and
  PDF; configurable license (All rights reserved or Creative Commons); optional AI/TDM
  reservation (`--tdm`); optional verify URL.
- **Images:** visible watermark (`corner`, `tiled`, `none`); EXIF + XMP (+ PNG iTXt) copyright
  metadata; EXIF orientation applied and ICC profile kept.
- **Privacy defaults:** phone number only with `--include-phone`; GPS, device serials and owner
  name stripped from EXIF (`--keep-exif` to keep them).
- **Keys and trust:** passphrase-encrypted OpenSSH Ed25519 keys; `pubkey` export with
  fingerprint; rotation, retirement and revocation; `trust add/list/remove` with `keys.json`;
  verification uses pinned keys only, never the key embedded in the file.
- **CLI:** `init`, `config`, `keygen`, `key`, `pubkey`, `trust`, `sign`, `verify`, `inspect`,
  with `--json` output and documented exit codes.
- A local append-only signing log.
- A Claude Code plugin marketplace with the `sign-artifacts` plugin.

### Security
- An internal security review found and fixed issues from Critical to Low before release; see
  [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

[Unreleased]: https://github.com/OpenTechIL/artifact-signer/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/OpenTechIL/artifact-signer/releases/tag/v0.1.0

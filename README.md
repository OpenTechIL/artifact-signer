# sign-artifacts

[![CI](https://github.com/OpenTechIL/artifact-signer/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenTechIL/artifact-signer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

**Put your name on your work, and prove it hasn't been changed.**

`sign-artifacts` is a command-line tool and Python library that marks your own files (text,
Markdown, source code, PNG, JPEG, WebP, PDF) with a visible copyright notice and standard
copyright metadata (EXIF, XMP, PDF Info), and signs them with an Ed25519 key. Anyone with your
public key can later check that a file is unmodified since you signed it. Any other file type can
be signed with a detached `.sig` file.

It also ships as a [Claude Code plugin](#use-it-from-claude-code), so you can say
"sign these files" or "is this PDF signed by me?" to Claude.

```text
$ sign-artifacts sign photo.jpg
signed  photo.jpg -> photo.signed.jpg
$ sign-artifacts verify photo.signed.jpg
VALID  photo.signed.jpg
  signer:    Jane Doe <jane@example.org>
  ...
```

> **Not legal advice.** This tool and this README are not legal advice. Copyright law has not
> been reviewed for your case or jurisdiction. Before relying on any of this in a dispute, ask an
> IP lawyer.

## Why

- **A visible notice** (your name on the work) is the legally meaningful part in most Berne
  Convention countries: it supports a presumption of authorship and makes an "innocent
  infringer" defence hard to raise.
- **Metadata** puts the same notice where image viewers, DAMs and search engines look for it.
- **A signature** lets you show, later, that a specific file is byte-for-byte what you
  published, using a key you published early in places you control.
- **Privacy by default:** GPS and device serials are stripped from images; your phone number is
  never embedded unless you ask.

## What a signature does and does not prove

| A `VALID` result **does** show | A `VALID` result does **not** show |
|---|---|
| The file is byte-for-byte unmodified since it was signed (integrity). | That the signer is the **author**: anyone can sign someone else's work. |
| It was signed by whoever holds the private key for that key ID (key possession). | **When** the work was created. The `created` time is claimed by the signer and is not proven. |
| | That the key belongs to a particular person. That link exists only if you publish your key early, in several places you control. |

- **Copyright exists without this tool.** In Berne Convention countries copyright arises
  automatically when an original work is fixed. Signing creates **evidence and notice**, not rights.
- The **visible notice** (your name on the work) is the legally important part. It is the basis
  for the presumption of authorship ("name appears on the work in the usual manner") and makes an
  "innocent infringer" defence hard to raise.
- **Any change breaks the signature.** This includes re-saving, re-encoding, cropping, and
  metadata stripping by websites and social networks. On such copies `verify` reports
  `INVALID` or `UNSIGNED`. Keep your originals and the signed files.
- For stronger date evidence, keep source files (RAWs, drafts, git history). Trusted timestamps
  (RFC 3161) are planned for v0.2.


## Install

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/).

```sh
# As a command-line tool
uv tool install git+https://github.com/OpenTechIL/artifact-signer
sign-artifacts --help

# Or run it once without installing
uvx --from git+https://github.com/OpenTechIL/artifact-signer sign-artifacts --help

# Or from a clone (for development)
git clone https://github.com/OpenTechIL/artifact-signer && cd artifact-signer
uv sync
uv run sign-artifacts --help
```

Optional: `exiftool` and `qpdf` are only used by some tests, never at runtime.

## Quick start

Want to see everything first, without touching your real config? Run the demo:
`bash examples/quickstart.sh` (see [`examples/`](examples/)).

```sh
# 1. Your identity (stored in ~/.config/sign-artifacts/config.toml; nothing personal is in the code)
sign-artifacts init --name "Jane Doe" --email jane@example.org

# 2. Create your signing key (encrypted OpenSSH Ed25519; asks for a passphrase twice)
sign-artifacts keygen

# 3. Export your public key + fingerprint and publish it yourself (website, GitHub, social
#    profiles; note the dates). The fingerprint and instructions are printed on stderr.
sign-artifacts pubkey -o me.pub                      # one "ssh-ed25519 ..." line
sign-artifacts pubkey --format json -o keys.json     # all your keys, incl. retired/revoked

# 4. Sign (inputs are never modified; output is <stem>.signed<ext>)
sign-artifacts sign photo.jpg                # -> photo.signed.jpg
sign-artifacts sign notes.md report.pdf --out-dir signed/
sign-artifacts sign art.webp                 # -> art.signed.webp + art.signed.webp.sig
sign-artifacts sign data.zip --sidecar-only  # -> data.zip.sig (file untouched)
sign-artifacts sign -r portfolio/            # every supported file in a directory

# 5. Verify
sign-artifacts verify photo.signed.jpg; echo $?     # 0 = VALID
sign-artifacts inspect photo.signed.jpg             # show notice/metadata, no verification
```

(From a clone, prefix commands with `uv run`.)

A phone number, if you store one with `init --phone`, is **never** embedded unless you pass
`--include-phone` on that run.

Signing a file that is already signed **re-signs** it: the old signature is replaced, the
visible notice is not drawn a second time, and the output shows the old signature's status.

`verify` output looks like this:

```
VALID  photo.signed.png
  signer:    Jane Doe <jane@example.org>
  key:       ed25519:3f9a1c0be2d47a91  SHA256:Xb3…  (trusted: "Jane Doe", active)
  signed at: 2026-11-03T10:15:00Z (claimed by signer, not independently timestamped)
  sha256:    9c1e…  (png-chunk/v1, embedded)
  license:   All rights reserved.
  note:      Proves this file is unchanged since it was signed with this key.
             It does not prove authorship or creation date.
```

Other results are `INVALID (MODIFIED)` (or `INVALID (<reason>)`), `UNTRUSTED KEY` and
`UNSIGNED`, each with an explanation. `-q` prints one line per file; `--json` prints the fields
as JSON.

### Verifying someone else's files

`verify` only trusts keys you pinned yourself. It never trusts the key embedded in a file.

```sh
sign-artifacts verify --pubkey keys.json report.signed.pdf     # trust only these keys
sign-artifacts trust add keys.json                              # or pin them permanently
sign-artifacts verify --json report.signed.pdf
```

`verify` exit codes: `0` VALID, `1` INVALID, `3` UNSIGNED, `4` UNTRUSTED KEY (signed, but by a
key you don't trust), `5` error (including unreadable, corrupt or encrypted input that carries no
signature), `2` usage error. `-q`, `--json` and `--home` work before or after the command name. With several files the exit code is the most severe.

## What gets added to each format

| Format | Visible notice | Metadata | Signature container |
|---|---|---|---|
| `.txt`, `.md` | header lines at the top (after front matter) | — | text block at the end of the file |
| `.json`, `.ipynb`, non-UTF-8 "text" | none (cannot hold comments) | — | `.sig` file, automatically, with a warning |
| source code (`.py .js .ts .go .rs .c .sql .css .html .xml .svg .yaml .toml` …) | header comment (after shebang/coding line/`<?xml?>`) | — | comment block at the end |
| PNG | watermark (lossless re-encode) | EXIF Artist/Copyright, iTXt Author/Copyright/Disclaimer, XMP | `iTXt` chunk `sign-artifacts` |
| JPEG | watermark (**one lossy re-encode**, quality 95, 4:4:4) | EXIF Artist/Copyright, XMP | `APP11` segment |
| WebP | watermark | EXIF + XMP | always a detached `.sig` file |
| PDF | small gray footer on every page (rotation-aware) | Info `/Author` `/Copyright` `/Rights`, XMP `dc:creator` `dc:rights` `xmpRights:*` | one appended incremental update |

The image watermark is `corner` (default; bottom-right, semi-transparent with an outline) or
`tiled` (the corner mark over a faint diagonal repeat, harder to crop out), or `none`. It uses the
bundled DejaVu Sans font. The text and PDF notice is the extended statement: the © line, plus
"No part of this work may be reproduced…" for all-rights-reserved, plus the optional TDM and
verify-URL sentences.

XMP fields: `dc:creator`, `dc:rights`, `xmpRights:Marked`, `xmpRights:UsageTerms` (extended
statement), `xmpRights:WebStatement` (license URL, else `identity.url`), `photoshop:Credit`, the
creator contact email (and phone only with `--include-phone`), `plus:DataMining` (only with the
TDM reservation), and `sa:KeyId`.

**Privacy defaults for images:** GPS location, camera/lens serial numbers, camera owner name,
host computer, MakerNote and the EXIF thumbnail are removed. A warning is printed when GPS was
present. `--keep-exif` keeps GPS and serials, but the thumbnail is always dropped because it
would show the un-watermarked original. Source XMP, IPTC and PNG text chunks are not carried over.

Useful `sign` options: `--license CC-BY-4.0`, `--tdm` / `--no-tdm` (AI/text-and-data-mining
reservation for this run), `--watermark corner|tiled|none` (`--no-watermark` = `none`; image
watermark only, metadata is still written; the PDF footer is controlled by `pdf.footer`),
`--keep-exif`, `--detached` (embed notice + metadata, signature in `<out>.sig`),
`-r` (directories; skips `*.signed.*` and `*.sig`), `--in-place`, `--force`, `--dry-run`,
`--no-log`, `-o FILE`, `--out-dir DIR`.

**Signing log:** every `sign` appends one JSON line (time, absolute paths, format, hash, key id,
license, claimed time; never the phone) to `<config>/signing-log.jsonl`. The file is only ever
appended to. You can publish it (e.g. in a git repository) as extra dated evidence.

## Configuration

`sign-artifacts config path|show|set KEY VALUE`. See
[`docs/config.example.toml`](docs/config.example.toml) for every field. Examples:

```sh
sign-artifacts config set notice.license CC-BY-NC-ND-4.0
sign-artifacts config set notice.year 2024-2026        # rendered "2024–2026"
sign-artifacts config set identity.url https://example.org/rights
sign-artifacts config set notice.verify_url https://example.org/keys.json   # adds a verify sentence
sign-artifacts config set notice.tdm_reservation true                       # AI/TDM reservation (off by default)
sign-artifacts config set image.watermark tiled
sign-artifacts config set image.position bottom-left
```

The config directory is `$SIGN_ARTIFACTS_HOME`, or `$XDG_CONFIG_HOME/sign-artifacts`, or
`~/.config/sign-artifacts` (`%APPDATA%\sign-artifacts` on Windows). `--home DIR` overrides it.

## Keys

- The private key is an **encrypted OpenSSH Ed25519 key** (bcrypt KDF), mode 0600, in
  `<config>/keys/`. It is never printed, logged or embedded. Back it up offline.
- Passphrase sources, in order: `--passphrase-file`, `$SIGN_ARTIFACTS_PASSPHRASE` (fine for CI,
  but readable by your other processes), the OS keychain (`uv sync --extra keyring`; entry
  `sign-artifacts` / key id), then an interactive prompt. It is never accepted as a CLI argument.
- **Rotation:** `keygen --force` retires the active key (`valid_to = now`) and creates a new one.
  Files signed with the old key before it was retired stay `VALID`. Re-publish `keys.json`.
  The retired **private** key is deleted (its public key is kept), because whoever steals it
  could sign new files with a back-dated time. `--keep-old-key` keeps it; revoke it if it leaks.
- `trust add` never un-revokes a key you have marked revoked, and never extends a retired key's
  validity (a stale `keys.json` cannot undo a revocation). `--allow-downgrade` overrides this.
- `--passphrase-file` must be `chmod 600`, like the key. Signing with an unencrypted key prints a
  warning every time. The trust store is refused if others can write it or its directory.
- **Revocation** (key compromised): `key revoke KEY_ID --reason "..."`. **All** signatures by
  that key become `INVALID`, because a stolen key can backdate `created`. Verifiers only learn
  about it when they refresh your published `keys.json` (`pubkey --format json`).
- `key import ~/.ssh/id_ed25519` imports an existing Ed25519 key. `key list` shows your keys.
- `pubkey` output is accepted by `ssh-keygen -lf` and shows the same fingerprint.

## Limitations (v0.1)

- English notices only. The PDF footer is limited to Latin-1 (WinAnsi) text; names outside
  Latin-1 need `pdf.footer = false` (the metadata still works). Input content in any language,
  including Hebrew, is preserved.
- Right-to-left names (Hebrew, Arabic) are drawn in the image watermark in logical order, without
  bidi reordering, so they read reversed. EXIF Artist/Copyright are ASCII-only: a non-Latin name is
  written there as "(see XMP dc:creator)" (with a warning); the full name is in XMP and EXIF
  XPAuthor.
- 16-bit PNGs are reduced to 8 bits per channel when a watermark is drawn (a warning is printed;
  `--watermark none` keeps the original pixels).
- Not supported: CMYK JPEG, animated PNG/WebP, encrypted PDFs, PDFs that already carry
  digital signatures, `.json`/`.ipynb` (no comment syntax). Use `--sidecar-only` for these and
  for any other file type.
- No trusted timestamps, no PAdES/Adobe-recognized PDF signatures, no C2PA, no legacy
  IPTC-IIM (rights go through XMP/IPTC Core and EXIF). Planned for later versions.
- The TDM reservation is a machine-readable statement (effective in the EU under DSM Art. 4(3));
  its effect elsewhere varies.
- The corner watermark is easy to crop. The metadata is easy to strip. Treat the signature as
  evidence for the files you keep, not as copy protection.
- Signing a PDF with a PDF/A declaration makes it non-conformant (a warning is printed).
- Python cannot reliably wipe key material from memory.
- Security review fixes (see [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) and the
  changelog in `docs/ARCHITECTURE.md`): the signature block is checked byte-for-byte, so nothing can be
  injected into it. Text and file names from a file are escaped before printing. Renaming a
  signed text file to a type that renders differently (e.g. `.md` → `.html`) makes it INVALID.

## Use it from Claude Code

This repository is also a [Claude Code](https://docs.claude.com/en/docs/claude-code) plugin
marketplace. The `sign-artifacts` plugin adds a skill, `/sign-artifacts:sign`, that signs,
verifies and inspects files with this tool, and that Claude uses on its own when you ask to sign
or verify something.

```bash
claude plugin marketplace add OpenTechIL/artifact-signer
claude plugin install sign-artifacts@sign-artifacts
```

(Inside Claude Code: `/plugin marketplace add OpenTechIL/artifact-signer`, then `/plugin`.)

Then just ask: *"sign everything in ./export with CC-BY-4.0"*, *"verify dist/report.signed.pdf"*,
*"what's embedded in this photo?"*. On first use Claude helps you run `init`; you run `keygen`
yourself because it asks for a passphrase. The skill never reads your private key. Details:
[`plugins/sign-artifacts/README.md`](plugins/sign-artifacts/README.md).

Working on a clone? Point the skill at it with `export SIGN_ARTIFACTS_PROJECT=/path/to/clone`, or
add the marketplace from the local path: `claude plugin marketplace add ./`.

## Use it as a library

```python
from pathlib import Path
from sign_artifacts import Status, sign_file, verify_file

res = sign_file(Path("notes.md"), out_dir=Path("signed"))
assert verify_file(res.output).status is Status.VALID
```

See [`examples/python_api.py`](examples/python_api.py).

## Development

```sh
uv sync
uv run pytest                 # oracle tests (exiftool, qpdf) skip if the tools are missing
uv run pytest --cov=sign_artifacts
uv run ruff check src tests examples && uv run ruff format --check src tests examples
uv run mypy
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Design:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). AI coding agents: see [AGENTS.md](AGENTS.md).

### Runtime dependencies and licenses

| Package | License |
|---|---|
| cryptography | Apache-2.0 OR BSD-3-Clause |
| bcrypt | Apache-2.0 |
| Pillow | MIT-CMU |
| pikepdf (bundles qpdf) | MPL-2.0 (qpdf: Apache-2.0) |
| click | BSD-3-Clause |
| tomli-w | MIT |
| keyring (optional) | MIT |
| DejaVu Sans font (bundled) | Bitstream Vera / DejaVu license (permissive), see `src/sign_artifacts/fonts/LICENSE-DejaVu.txt` |

No GPL/AGPL dependencies. A test checks this. The PDF footer width table comes from Adobe's
Core 14 AFM metrics (free to redistribute with their notice; see
`src/sign_artifacts/formats/_helvetica_widths.py`). The watermark uses the bundled DejaVu Sans
unless `image.font_path` is set.


## Contributing, security, conduct

- [CONTRIBUTING.md](CONTRIBUTING.md): setup, tests, coding rules, PR checklist.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- [CHANGELOG.md](CHANGELOG.md).

## License

MIT, see [LICENSE](LICENSE). The bundled DejaVu Sans font has its own permissive license
(`src/sign_artifacts/fonts/LICENSE-DejaVu.txt`).

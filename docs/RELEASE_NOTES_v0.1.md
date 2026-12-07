# sign-artifacts 0.1.0 — Release notes

Date: 2026-11-03 · License: MIT · Python ≥ 3.11 · managed with uv

First release. `sign-artifacts` adds a visible copyright notice and standard copyright metadata to your own files and signs them with an Ed25519 key. Anyone with your public key can then check that a file has not been modified since you signed it.

> Not legal advice. A `VALID` result proves integrity and possession of the key. It does not prove authorship or creation date. See the README section "What a signature does and does not prove".

## Highlights

- **Formats**
  - Text and Markdown, plus source code with a comment-style header and footer.
  - PNG and JPEG with an embedded signature.
  - WebP, JSON, `.ipynb` and non-UTF-8 text are signed with a sidecar `.sig` automatically.
  - PDF, with the signature appended as one incremental update.
  - Any other file type with `--sidecar-only`.
- **Notices**
  - The short notice is `© {year} {name}. All rights reserved.`
  - Text files get an extended statement. The PDF gets a footer on every page and its metadata gets the extended statement.
  - The license is configurable: "All rights reserved" (default) or Creative Commons.
  - Optional AI/TDM reservation (`--tdm`).
  - Optional verify URL.
- **Images**
  - Visible watermark: `corner` (default), `tiled` or `none`.
  - EXIF + XMP (+ PNG iTXt) copyright metadata.
  - EXIF orientation applied and ICC profile kept.
- **Privacy defaults**
  - Phone number only with `--include-phone`.
  - GPS, device serials and owner name stripped from EXIF, with a warning (`--keep-exif` to keep them).
  - Identity lives in local config, never in code.
- **Keys and trust**
  - Passphrase-encrypted OpenSSH Ed25519 key.
  - `pubkey` exports the key with its fingerprint for publishing.
  - Key rotation, retire and revoke.
  - `trust add/list/remove` with `keys.json`.
  - Verification uses pinned keys only, never the key embedded in the file.
- **Commands:** `init`, `config`, `keygen`, `key`, `pubkey`, `trust`, `sign` (multi-file, `-r`, `--dry-run`, `--in-place`), `verify` (`--json`, `--pubkey`), `inspect`.
- **Exit codes**
  | Code | Meaning |
  |---|---|
  | 0 | VALID |
  | 1 | INVALID |
  | 2 | usage error |
  | 3 | UNSIGNED |
  | 4 | UNTRUSTED KEY |
  | 5 | error |

  `verify` also prints an explanation of the result.
- **Evidence:** a local append-only signing log.

## Quality

- 294 tests passed, 5 skipped (the exiftool/qpdf oracle tests). ruff and mypy are clean.
- Security review: all Critical/High/Medium/Low findings are fixed (`docs/SECURITY_REVIEW.md`).
- QA acceptance: QA-01..QA-16 are fixed except QA-10, which is documented (`docs/QA_REPORT.md`).

## Known limitations

- English notices only.
  - The PDF footer supports Latin-1 text only.
  - Right-to-left names are drawn reversed in the image watermark (QA-10).
  - Non-Latin names appear only in XMP and XPAuthor, not in EXIF Artist/Copyright.
- 16-bit PNGs are reduced to 8 bits when a watermark is drawn (with a warning). Progressive JPEGs are re-encoded as baseline.
- Not supported for embedded signing: CMYK JPEG, animated images, encrypted PDFs and already-signed PDFs. Use `--sidecar-only` for these.
- Signing a PDF/A file makes it non-conformant (with a warning).
- Not in this release: trusted timestamps, PAdES, C2PA and IPTC-IIM.
- Any re-save, re-encode or metadata stripping (for example by social media) breaks the signature. Keep your originals.

## Before you rely on it

- The exiftool/qpdf oracle tests and the CI workflow have not run yet. Push the repo and confirm CI is green.
- Verify where the bundled font came from.
- Pin pikepdf to the tested version (10.17.x).
- Publish your public key and fingerprint.
- Have the notice wording reviewed by an Israeli IP lawyer.

See `docs/PROJECT_PLAN.md` §10 for details.

## Next (v0.2)

- RFC 3161 trusted timestamps.
- Security hardening for info items I-1, I-2 and I-6..I-8.
- Hebrew/RTL notices and watermark.
- Optional PAdES.
- Embedded WebP signature.
- SSHSIG export.

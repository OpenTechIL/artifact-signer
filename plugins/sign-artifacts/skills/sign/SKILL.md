---
name: sign
description: Sign files with Yehuda's copyright notice + Ed25519 signature, or verify/inspect signed files, using the local sign-artifacts app. Use when the user asks to sign, copyright-stamp, watermark, protect, verify, check the signature of, or inspect text, image (PNG/JPEG/WebP) or PDF files — e.g. "sign these files", "add my copyright to this image", "is this file signed by me?", "verify output/report.pdf".
---

# sign-artifacts: sign & verify files

The app is the sign-artifacts repo (Python, uv), by default at `/Users/yehuda/Projects/OpenTech/sign-artifacts`. `$SIGN_ARTIFACTS_PROJECT` overrides that path. Always invoke it as:

```bash
SA() { uv run --project "${SIGN_ARTIFACTS_PROJECT:-/Users/yehuda/Projects/OpenTech/sign-artifacts}" sign-artifacts "$@"; }
SA <command> ...
```

Define the function in the same Bash call that uses it. Use a function, not a `$SA` variable, because zsh does not word-split variables.

`--project` keeps the current working directory, so relative file paths work. The owner's config and key live in `~/.config/sign-artifacts/`: identity Yehuda Korotkin <it.is.yehuda@gmail.com>, key `ed25519:3212ca51d0e84f08`. **Never read, print, copy or modify the files in `~/.config/sign-artifacts/keys/`.** They hold the private key.

## Signing

1. Resolve the input paths and the output location. If the user didn't give an output location, use `--out-dir <dir>/output` next to the inputs, or the default `<stem>.signed<ext>` beside each file. Never use `--in-place` unless the user explicitly asks to overwrite the originals.
2. Pick the mode for each file type:
   | Type | Command | Result |
   |---|---|---|
   | `.txt .md` and source code | `sign FILE` | notice header + signature footer comment |
   | PNG / JPEG | `sign FILE` | visible corner notice + EXIF/XMP + embedded signature; GPS/serials stripped |
   | WebP | `sign FILE` | notice + metadata; signature in `<out>.sig` |
   | PDF | `sign FILE` | footer on every page + metadata + embedded signature |
   | encrypted/already-signed PDF, `.json`, `.ipynb`, or any other format (`.hdr`, `.zip`, video…) | `sign FILE --sidecar-only` | file untouched; `<file>.sig` written |
   Unknown binary types fail (exit 5) without `--sidecar-only`. Retry those with it.
3. Run the command, e.g.:
   ```bash
   SA sign a.pdf b.png notes.md --out-dir output
   SA sign raw.hdr --sidecar-only --out-dir output
   SA sign -r folder/ --out-dir output        # recursive; outputs land flat in output/
   ```
   Useful options:
   - `--include-phone`: only if the user explicitly asks. The phone is off by default for privacy.
   - `--watermark corner|tiled|none`
   - `--license CC-BY-4.0`
   - `--tdm`: AI/data-mining reservation
   - `--keep-exif`: keep GPS and serials
   - `--dry-run`
   - `--force`: overwrite existing outputs
4. **Always verify what you just signed** (step below) and report each file's result.

## Verifying

```bash
SA -q verify FILE...                         # one line per file
SA verify FILE --sig FILE.sig                # sidecar signature (file and .sig may be in different dirs)
SA verify --pubkey keys.json FILE            # trust ONLY the given public key (third-party style check)
SA --json verify FILE...                     # machine-readable
```

Exit codes:
- `0` VALID
- `1` INVALID: modified, damaged, revoked key or malformed signature
- `3` UNSIGNED
- `4` UNTRUSTED KEY: signed, but not by a trusted key
- `5` error, e.g. an unreadable or unsupported file

For multiple files, the exit code is the most severe result. To verify a sidecar-signed file, find its `.sig`, which is often in the output dir, and pass it with `--sig`.

When reporting, state exactly what VALID proves: the file is unchanged since it was signed with that key. It does **not** prove authorship or the creation date, because the signing time is claimed by the signer. If the result is INVALID, say the file was changed after signing. Re-saving, re-compressing or uploading to social media also breaks signatures; the visible notice remains.

## Inspecting

`SA inspect FILE...` shows the notice, metadata, signer, key id and claimed time **without** verifying. Use it for "what's embedded in this file?" questions, and always say that inspect is not verification.

## Public key / trust

- `SA pubkey --format json -o keys.json` exports the public key for publishing (README, website, GitHub).
- `SA trust add keys.json` lets someone else (or another machine) trust the key. `SA trust list` shows trusted keys.
- Don't run `keygen`, `key revoke` or `trust remove` unless the user explicitly asks. Confirm first: these change the signing identity.

## Troubleshooting

- "PDF footer: name not Latin-1": the PDF footer is Latin-1 only. Use `--sidecar-only` or set `pdf.footer = false`.
- Encrypted PDF: use `--sidecar-only`.
- An output already exists: add `--force`, or choose another `--out-dir`.
- Behaviour details are in the project's `README.md` and `docs/ARCHITECTURE.md`.

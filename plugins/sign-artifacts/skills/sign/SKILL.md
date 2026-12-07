---
name: sign
description: Sign files with the user's copyright notice and an Ed25519 signature, or verify/inspect signed files, using the sign-artifacts CLI. Use when the user asks to sign, copyright-stamp, watermark, protect, verify, check the signature of, or inspect text, Markdown, source code, image (PNG/JPEG/WebP) or PDF files, or any file with a detached .sig. Examples - "sign these files", "add my copyright to this image", "is this file signed by me?", "verify output/report.pdf", "what's embedded in this PDF?".
---

# sign-artifacts: sign, verify and inspect files

`sign-artifacts` adds a visible copyright notice plus copyright metadata to the user's own files
and signs them with an Ed25519 key. Anyone with the matching public key can check the file is
unchanged since signing. Project: https://github.com/OpenTechIL/artifact-signer

## 1. Find the CLI

Define this function in the **same** Bash call that uses it (a function, not a `$SA` variable:
zsh does not word-split variables):

```bash
SA() {
  if command -v sign-artifacts >/dev/null 2>&1; then sign-artifacts "$@"
  elif [ -n "${SIGN_ARTIFACTS_PROJECT:-}" ]; then uv run --project "$SIGN_ARTIFACTS_PROJECT" sign-artifacts "$@"
  else uvx --from git+https://github.com/OpenTechIL/artifact-signer sign-artifacts "$@"; fi
}
SA --version
```

- An installed `sign-artifacts` (e.g. `uv tool install git+https://github.com/OpenTechIL/artifact-signer`) wins.
- `$SIGN_ARTIFACTS_PROJECT` points at a local checkout (for contributors). `uv run --project` keeps the
  current directory, so relative file paths still work.
- Otherwise `uvx` runs it straight from GitHub. If `uv` is missing, tell the user to install it
  (https://docs.astral.sh/uv/) and stop.

## 2. First run: identity and key

Check with `SA config show`. If there is no config or no active key:

1. Ask the user for the name and email to put in notices (never guess them), then run
   `SA init --name "..." --email ...`. A phone number is optional and only embedded with
   `--include-phone`.
2. Key creation asks for a passphrase interactively, which you cannot type. Ask the user to run
   it themselves with the `!` prefix: `! sign-artifacts keygen` (or the `uv run --project …` /
   `uvx …` form). Do not create an unencrypted key (`--no-passphrase`) unless the user explicitly
   asks for one and understands the risk.
3. Suggest publishing the public key: `SA pubkey --format json -o keys.json`.

**Never read, print, copy, upload or modify anything in the `keys/` folder of the config
directory** (`SA config path` shows where it is). It holds the private key.

## 3. Signing

1. Resolve the input paths and an output location. If the user gave none, use the default
   (`<stem>.signed<ext>` beside each file) or `--out-dir signed/`. Never use `--in-place` unless
   the user explicitly asks to overwrite originals. Inputs are otherwise never modified.
2. Pick the mode per file type:

   | Type | Command | Result |
   |---|---|---|
   | `.txt`, `.md`, source code | `sign FILE` | notice header + signature footer comment |
   | PNG / JPEG | `sign FILE` | visible corner notice + EXIF/XMP + embedded signature; GPS/serials stripped |
   | WebP | `sign FILE` | notice + metadata; signature in `<out>.sig` |
   | PDF | `sign FILE` | footer on every page + metadata + embedded signature |
   | `.json`, `.ipynb`, non-UTF-8 text | `sign FILE` | file content unchanged; `.sig` written automatically |
   | encrypted/already-signed PDF, CMYK JPEG, animated images, any other type (`.zip`, video…) | `sign FILE --sidecar-only` | file untouched; `<file>.sig` written |

   Unknown binary types fail (exit 5) without `--sidecar-only`; retry those with it.
3. Run it, for example:

   ```bash
   SA sign a.pdf b.png notes.md --out-dir signed
   SA sign data.zip --sidecar-only --out-dir signed
   SA sign -r folder/ --out-dir signed        # recursive; skips *.signed.* and *.sig
   ```

   Options worth knowing: `--license CC-BY-4.0` (default "All rights reserved"),
   `--tdm` (AI/text-and-data-mining reservation), `--watermark corner|tiled|none`,
   `--keep-exif` (keeps GPS/serials, ask first), `--include-phone` (only if the user explicitly
   asks), `--dry-run`, `--force` (overwrite existing outputs).
4. If the passphrase is needed and there is no TTY, signing fails. Ask the user to run the
   command with `!`, or to set up the OS keychain (`keyring` extra) or a `chmod 600`
   `--passphrase-file`. Never ask the user to paste the passphrase into the chat.
5. **Always verify what you just signed** (next section) and report each file's result.

## 4. Verifying

```bash
SA -q verify FILE...                  # one line per file
SA verify FILE --sig FILE.sig         # detached signature in another place
SA verify --pubkey keys.json FILE     # trust ONLY the given keys (checking someone else's files)
SA --json verify FILE...              # machine-readable
```

Exit codes: `0` VALID · `1` INVALID (modified, damaged, revoked key) · `3` UNSIGNED ·
`4` UNTRUSTED KEY (signed, but not by a trusted key) · `5` error · `2` usage error.
With several files the exit code is the most severe result.

When reporting, say exactly what VALID proves: the file is unchanged since it was signed with
that key. It does **not** prove authorship or creation date (the signing time is claimed by the
signer). INVALID means the file changed after signing. Re-saving, re-compressing or uploading to
social media also breaks signatures; the visible notice remains.

## 5. Inspecting

`SA inspect FILE...` shows the notice, metadata, signer, key id and claimed time **without**
verifying. Use it for "what's embedded in this file?" and always say inspect is not verification.

## 6. Keys and trust

- `SA pubkey --format json -o keys.json` exports public keys for publishing.
- `SA trust add keys.json` trusts someone else's keys; `SA trust list` shows trusted keys.
- Do not run `keygen --force` (rotation), `key revoke` or `trust remove` unless the user
  explicitly asks. Confirm first: these change the signing identity or what verifies.

## 7. Troubleshooting

- "PDF footer: name not Latin-1": the PDF footer is Latin-1 only. Use `--sidecar-only`, or
  `SA config set pdf.footer false` (metadata is still written).
- Encrypted PDF: use `--sidecar-only`.
- Output already exists: add `--force` or pick another `--out-dir`.
- More detail: the project README and `docs/ARCHITECTURE.md`.

# Examples

| Example | What it shows |
|---|---|
| [`quickstart.sh`](quickstart.sh) | The whole flow in a throwaway config home: `init` → `keygen` → `sign` (Markdown, Python, PNG) → `verify` → tamper → `verify` again (INVALID) → export the public key. Safe to run: it never touches `~/.config/sign-artifacts`. |
| [`python_api.py`](python_api.py) | Using the library: `sign_file`, `verify_file`, `inspect_file`. |
| [`ci/verify-release.yml`](ci/verify-release.yml) | A GitHub Actions job that fails unless every signed release file verifies under your published `keys.json`. |
| [`files/`](files/) | Small sample inputs (`hello.md`, `hello.py`). |

Run from the repository root:

```sh
bash examples/quickstart.sh

export SIGN_ARTIFACTS_HOME="$(mktemp -d)" SIGN_ARTIFACTS_PASSPHRASE=demo-only
uv run sign-artifacts init --name "Jane Doe" --email jane@example.org
uv run sign-artifacts keygen
uv run python examples/python_api.py examples/files/hello.md
```

`SIGN_ARTIFACTS_PASSPHRASE` is fine for demos and CI. For your real key, let `keygen` prompt
for a passphrase, or use the OS keychain (`uv sync --extra keyring`).

## Common recipes

```sh
# Sign everything in a folder, outputs in one place
sign-artifacts sign -r portfolio/ --out-dir signed/

# Creative Commons instead of "All rights reserved", plus an AI/TDM reservation
sign-artifacts sign photo.jpg --license CC-BY-NC-4.0 --tdm

# Harder-to-crop image watermark
sign-artifacts sign photo.jpg --watermark tiled

# Any file type, untouched, with a detached signature
sign-artifacts sign dataset.zip --sidecar-only          # -> dataset.zip.sig
sign-artifacts verify dataset.zip --sig dataset.zip.sig

# Verify someone else's files with only their published keys
sign-artifacts verify --pubkey their-keys.json report.signed.pdf

# Machine-readable output
sign-artifacts --json verify signed/*
```

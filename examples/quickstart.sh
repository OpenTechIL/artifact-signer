#!/usr/bin/env bash
# End-to-end demo: init -> keygen -> sign -> verify -> tamper -> verify again.
#
# Runs in a throwaway config home, so it never touches your real identity or keys
# (~/.config/sign-artifacts). Run from the repository root:
#
#   bash examples/quickstart.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export SIGN_ARTIFACTS_HOME="$WORK/home"      # isolated config + keys
export SIGN_ARTIFACTS_PASSPHRASE="demo-only" # CI/demo only; use a prompt or keyring for real keys
SA() { uv run --quiet --project "$REPO" sign-artifacts "$@"; }

echo "== 1. identity"
SA init --name "Jane Doe" --email jane@example.org

echo "== 2. signing key"
SA keygen

echo "== 3. sample files"
cp "$REPO"/examples/files/* "$WORK/"
uv run --quiet --project "$REPO" python - "$WORK/photo.png" <<'PY'
import sys
from PIL import Image, ImageDraw
img = Image.new("RGB", (640, 400), (40, 90, 160))
ImageDraw.Draw(img).ellipse((220, 100, 420, 300), fill=(250, 200, 60))
img.save(sys.argv[1])
PY

echo "== 4. sign"
SA sign "$WORK/hello.md" "$WORK/hello.py" "$WORK/photo.png" --out-dir "$WORK/signed"
ls -1 "$WORK/signed"

echo "== 5. verify (expect VALID, exit 0)"
SA verify "$WORK/signed/"*

echo "== 6. inspect (shows embedded data; does NOT verify)"
SA inspect "$WORK/signed/photo.signed.png"

echo "== 7. tamper with a signed file and verify again (expect INVALID, exit 1)"
sed -i.bak 's/world/mallory/' "$WORK/signed/hello.signed.py" && rm "$WORK/signed/hello.signed.py.bak"
set +e
SA -q verify "$WORK/signed/hello.signed.py"
echo "exit code: $?"
set -e

echo "== 8. export the public key others need to verify your files"
SA pubkey --format json -o "$WORK/keys.json"
echo "Done. (Everything above lived in $WORK and is now deleted.)"

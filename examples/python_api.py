"""Use sign-artifacts as a library: sign a file, verify it, inspect it.

Needs an identity and a key first (`sign-artifacts init` + `sign-artifacts keygen`).
Try it in a throwaway home so your real key is never touched:

    export SIGN_ARTIFACTS_HOME="$(mktemp -d)" SIGN_ARTIFACTS_PASSPHRASE=demo-only
    uv run sign-artifacts init --name "Jane Doe" --email jane@example.org
    uv run sign-artifacts keygen
    uv run python examples/python_api.py examples/files/hello.md
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from sign_artifacts import Status, inspect_file, sign_file, verify_file


def main(src: Path) -> int:
    out_dir = Path(tempfile.mkdtemp(prefix="signed-"))

    # Sign: loads config + active key from $SIGN_ARTIFACTS_HOME (or ~/.config/sign-artifacts).
    # The input is never modified; the output is <stem>.signed<ext> in out_dir.
    res = sign_file(src, out_dir=out_dir)
    print(f"signed:   {res.output}" + (f"  (signature in {res.sidecar})" if res.sidecar else ""))
    if res.output is None:  # only None for --sidecar-only / dry runs
        return 1

    # Verify against your trust store (your own keys are trusted after keygen).
    v = verify_file(res.output)
    signer = v.statement.signer if v.statement else {}
    print(f"verify:   {v.status.name}  signer={signer.get('name')} <{signer.get('email')}>")

    # Inspect shows what is embedded. It is NOT a verification.
    rep = inspect_file(res.output)
    print(f"inspect:  format={rep.format}")

    return 0 if v.status is Status.VALID else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "examples/files/hello.md")))

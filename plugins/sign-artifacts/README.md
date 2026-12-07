# sign-artifacts Claude Code plugin

One skill, `/sign-artifacts:sign`, that lets Claude sign, verify and inspect files with the
[sign-artifacts](https://github.com/OpenTechIL/artifact-signer) CLI. Claude also picks it up on its own
when you say things like "sign these files", "add my copyright to this image" or
"is report.pdf signed by me?".

## Install

```bash
claude plugin marketplace add OpenTechIL/artifact-signer
claude plugin install sign-artifacts@sign-artifacts
```

Or from inside Claude Code: `/plugin marketplace add OpenTechIL/artifact-signer`, then `/plugin`.

## Requirements

- [uv](https://docs.astral.sh/uv/). The skill uses, in order: an installed `sign-artifacts`
  command (`uv tool install git+https://github.com/OpenTechIL/artifact-signer`), a local checkout in
  `$SIGN_ARTIFACTS_PROJECT`, or `uvx` straight from GitHub.
- A one-time setup: `sign-artifacts init --name "..." --email ...` and `sign-artifacts keygen`.
  Claude walks you through it; `keygen` asks for a passphrase, so you run that one yourself
  (type `! sign-artifacts keygen` in Claude Code).

## What the skill will not do

- Read, print or copy your private key (`<config>/keys/`).
- Overwrite originals (`--in-place`), embed your phone number, keep GPS EXIF, rotate or revoke
  keys, or remove trusted keys, unless you ask for it.
- Claim more than a signature proves: VALID means "unchanged since signed with this key", not
  authorship or creation date.

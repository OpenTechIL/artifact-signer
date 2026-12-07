# Security policy

`sign-artifacts` is a signing tool, so security bugs matter more than usual. Thank you for
reporting them responsibly.

## Supported versions

| Version | Supported |
|---|---|
| latest release / `main` | yes |
| older | no |

## Reporting a vulnerability

**Do not open a public issue.** Report privately through GitHub:
[Security → Report a vulnerability](https://github.com/OpenTechIL/artifact-signer/security/advisories/new).

Please include the version or commit, your OS and Python version, and a minimal proof of concept
(a script plus the input files, generated with a throwaway key). We aim to acknowledge reports
within 7 days and to agree a disclosure date with you.

## What counts

In scope, for example:

- A modified or forged file that `verify` reports as `VALID`, or that looks `VALID` to the
  person reading the output (e.g. terminal escape injection).
- A file signed by an untrusted, retired or revoked key reported as trusted and `VALID`.
- Leaks of private key material or passphrases (logs, outputs, temp files, error messages).
- Owner data (e.g. the phone number) embedded without `--include-phone`, or GPS/serial EXIF kept
  without `--keep-exif`.
- Crashes or resource exhaustion on crafted input during `verify` or `inspect`.

Out of scope: the documented limitations in the README ("What a signature does and does not
prove", "Limitations"), for example that a signature does not prove authorship or creation time,
that watermarks can be cropped, or that re-encoding breaks signatures.

## Past review

The pre-release security review, its proofs of concept and the fixes are in
[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md). Regression tests live in
`tests/test_security.py`.

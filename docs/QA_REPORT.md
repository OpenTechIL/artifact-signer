# sign-artifacts v0.1 — QA acceptance report

Date: 2026-11-03. Build: `sign-artifacts 0.1.0`, Python 3.14 venv, Pillow 13 / pikepdf 10.17, macOS.
Scope: independent black-box acceptance testing of the real CLI against `PROJECT_PLAN.md`
(FR-1..18, NFR-1..11), plus `ARCHITECTURE.md` §4/§5 and the README.

**Method.** Every run used a fresh `SIGN_ARTIFACTS_HOME` in a scratch directory. Separate homes
were used for the signer, a second signer, a pubkey-only verifier, and copies made for the rotation
and revocation runs. `~/.config/sign-artifacts` and `tests/files/` were not touched. Fixtures were
generated with `tests/fixtures.py` helpers plus hand-built ones: Hebrew/CRLF/BOM/empty/mixed-EOL
text, a 16 MB text file, RGBA, palette, gray, 16-bit gray and 16-bit RGB PNG, JPEG with EXIF
orientation 6 + GPS + serials, a progressive JPEG, a 28 MB 6000×4000 JPEG, CMYK JPEG, lossy WebP,
6-page and 100-page PDFs, a PDF with an AcroForm text field and existing docinfo + XMP, encrypted,
`/Sig`-field and PDF/A PDFs, corrupt PNG/PDF, and an unknown binary.

**Not available locally:** `exiftool` and `qpdf`. The FR-7 exiftool oracle and the qpdf check were
not run (the 5 suite skips). Metadata was read with Pillow/pikepdf instead, and PDF structure was
checked with pikepdf `check_pdf_syntax()` + pypdf text extraction.

**New tests:** `tests/test_acceptance.py`. 12 regression guards pass. 11 strict `xfail` tests
reproduce bugs QA-01..QA-08, and each was confirmed with `--runxfail` to fail for the reported
reason. Suite: **218 passed, 5 skipped, 11 xfailed**.

## 1. Traceability

| Req | Evidence (CLI runs unless noted) | Result |
|---|---|---|
| FR-1 identity / phone | Name+email in every output. Phone (`050-000-1234`) absent from all default outputs (grep over PNG/JPEG/PDF/TXT and the signing log). Present with `--include-phone` (PNG, JPEG, TXT; PDF footer). Config changes (year range, URL, verify_url) show up in new outputs. PII grep of `src/`, `tests/*.py`: clean (only `authors` in `pyproject.toml`). | PASS |
| FR-2 keys | Key file is `-----BEGIN OPENSSH PRIVATE KEY-----`, aes256-ctr, mode 0600; `ssh-keygen -y` fails without the passphrase and works with it. `keygen` again → exit 5 "use --force". `keygen` prints the fingerprint; `pubkey -o me.pub` → `ssh-keygen -lf` gives the identical `SHA256:` fingerprint. `key import` of an ssh-keygen Ed25519 key matches `ssh-keygen -lf`; RSA refused. | PASS |
| FR-3 notice wording | `© 2026 Test Author. All rights reserved. No part…`; year `2024-2026` → `2024–2026`; verify sentence only when `verify_url` is set. | PASS |
| FR-4 license / TDM | `--license CC-BY-NC-ND-4.0 --tdm`: license + URL + TDM sentence in the text header; PNG XMP has `UsageTerms`, `WebStatement`, `DataMining`. Default: "All rights reserved", no `DataMining`. Unknown license → clear error, exit 5. | PASS |
| FR-5 text | Hebrew LF/CRLF/BOM, empty, no-final-EOL, mixed EOL, front matter, shebang+coding line, file names with spaces and Hebrew. Original bytes appear contiguous in the output (BOM kept). EOL kept. LF↔CRLF conversion → VALID. One-letter Hebrew edit, trailing space, header edit → INVALID. Renaming the file → still VALID. | PASS |
| FR-6 visible notice | Pixel diff confined to bottom-right (or bottom-left with `image.position`). Dimensions unchanged. Orientation 6 → output transposed to 480×640 with Orientation=1. ICC kept (JPEG). `tiled` covers the whole image; `none` changes no pixels. Watermark visible on RGBA/P/L/16-bit. Hebrew name drawn in wrong (LTR) order (QA-10). | PASS (see QA-06, QA-10) |
| FR-7 image metadata | EXIF Artist/Copyright, XMP `dc:creator dc:rights xmpRights:Marked UsageTerms photoshop:Credit sa:KeyId CiEmailWork`, PNG iTXt Author/Copyright/Disclaimer present (Pillow). `WebStatement` appears only when a URL/license URL exists, which is by design. exiftool oracle not run. A non-Latin name leaves EXIF Artist blank (QA-07). | PARTIAL |
| FR-8 EXIF privacy | Default: no GPS IFD, BodySerial, LensSerial, OwnerName, HostComputer; "GPS location removed" warning. `--keep-exif`: GPS, serials, owner and host all kept. Re-sign of an output keeps it clean. | PASS |
| FR-9 PDF | Footer on every page (pypdf text on all 6 and 100 pages, rotations 0/90/180/270, CropBox offset). Info `/Author /Copyright /Rights`, XMP `dc:creator dc:rights Marked UsageTerms sa:KeyId`. Existing `/Title /Subject /Keywords /Producer` kept. AcroForm field + widget kept. `check_pdf_syntax()` clean. Exactly one appended revision. Flipped byte, appended junk, pikepdf re-save → INVALID. A docinfo `/Subject` overwrites an existing XMP `dc:description` (QA-13). | PASS |
| FR-10 PDF refusals | Encrypted → "encrypted PDF is not supported", exit 5, no output (no `--sidecar-only` hint). `/Sig` field → error suggesting `--sidecar-only`, exit 5, no output. `--sidecar-only` works for the `/Sig` PDF but **crashes for the encrypted PDF** (QA-02). | PARTIAL |
| FR-11 binding / sidecar | Exactly one container after sign/re-sign (PNG 1 iTXt, JPEG 1 APP11, PDF 1 `/SignArtifactsSig`, TXT 1 block). JSON / Latin-1 text → automatic `.sig` + warning, input unchanged. Unknown binary refused; with `--sidecar-only` → VALID via `--sig`. WebP → `.signed.webp` + `.sig`. | PASS (QA-02 for encrypted PDF) |
| FR-12 verify / trust | VALID 0, INVALID 1, UNSIGNED 3, UNTRUSTED KEY 4, error 5, usage 2. Multi-file → most severe (1 > 4 > 3 > 0 checked). `--pubkey` with .pub, keys.json and an inline `ssh-ed25519` string; it trusts only those keys. A pubkey-only home (no private key) verifies after `trust add`. Wrong key → UNTRUSTED KEY. Retired key: old files VALID, signing with it refused. Revoked → INVALID (KEY_REVOKED), also via a refreshed keys.json. **Revocation is lost on `trust add` of an older key file** (QA-01). Encrypted PDF crash → exit 1 (QA-03). | PARTIAL |
| FR-13 explanatory output | Hash, key id, fingerprint, signer, "claimed by signer…" and the re-save explanation appear for each status. On INVALID the key is shown as "(NOT trusted)" even when pinned (QA-05). Reason and note repeat the same sentence. | PARTIAL |
| FR-14 inspect | Works on TXT/MD/PY/PNG/JPEG/WebP/PDF, unsigned and unknown files. `--json` valid. Text header list drops wrapped lines (QA-14). Crashes on encrypted PDF (QA-03). | PARTIAL |
| FR-15 re-sign | PNG/JPEG/PDF/TXT: one container, VALID, "(previous signature: VALID)", no second watermark (pixel diff None), one footer per page, no JPEG re-encode on re-sign. | PASS |
| FR-16 corrupt input | `sign` corrupt PNG/PDF, fake JPEG, CMYK → clear error, exit 5, no output. `verify` of corrupt unsigned files → `INVALID (MALFORMED) … malformed signature`, exit 1 (QA-08). Error text leaks `<_io.BytesIO object at 0x…>` (QA-12). | PARTIAL |
| FR-17 signing log | One JSON line per sign (52 lines over the session), none on `--dry-run`, no phone, no key material. | PASS |
| FR-18 batch / -r | `-r` over nested dirs with spaces and Unicode names: signs supported files, skips `*.signed.*`, auto-sidecars JSON, reports the corrupt one, prints a summary, exit 5 on any failure. Directory without `-r` → error. Second run: "exists; use --force". | PASS |
| NFR-1 uv | `uv run sign-artifacts --help`, `uv run pytest` work. Fresh-clone install not tested. | PASS |
| NFR-2 MIT / deps | MIT LICENSE. Deps permissive (README table, `test_m0_policy`). The CI workflow has no separate license-check step; it relies on that pytest policy test. | PASS |
| NFR-3 key secrecy | Raw seed (raw/hex/b64/b64url) not found in any of 87 output files or the log. `.gitignore` covers `*.key`, `keys/`, `config.toml`, `trusted_keys.json`. | PASS |
| NFR-4 privacy defaults | See FR-1/FR-8. `config.toml` (holds the phone) is written mode 0644 (QA-15). | PASS |
| NFR-5 non-destructive | SHA-256 of all inputs identical after sign, re-sign and dry-run. `--in-place` overwrites only on request. out==in refused. `--dry-run` writes nothing. | PASS |
| NFR-6 quality | 218 pass / 5 skip (oracles) / 11 xfail. ruff clean on the new test file. | PASS |
| NFR-7 performance | 28 MB 6000×4000 JPEG sign 0.86 s; 100-page PDF sign 0.29 s; 16 MB text 0.73 s; verify of all three 0.29 s. | PASS |
| NFR-8 fidelity | JPEG q95, ICC kept. PNG RGBA/P/L lossless outside the notice (P/L are promoted to RGBA, so files grow ~2–3.5×). 16-bit PNG reduced to 8-bit: warned for gray, **silent for RGB** (QA-06). Progressive JPEG becomes baseline (QA-16). | PARTIAL |
| NFR-9 Unicode | Hebrew text content and a Hebrew PDF `/Title` preserved and VALID. Hebrew identity: PDF refused with a clear message (documented), EXIF blanked (QA-07), watermark mis-ordered (QA-10). | PARTIAL |
| NFR-10 README | Covers every command. Two README examples fail as written: `verify --json FILE` (QA-04). | PARTIAL |
| NFR-11 no over-claiming | VALID note: "does not prove authorship or creation date"; "claimed by signer, not independently timestamped"; README disclaimer and table. | PASS |

## 2. Bugs (ranked)

| ID | Sev | Summary |
|---|---|---|
| QA-01 | **High (security)** | `trust add` of an older keys.json or a `.pub` silently un-revokes a revoked key |
| QA-02 | **High** | `sign encrypted.pdf --sidecar-only` crashes with a traceback (README says to do exactly this) |
| QA-03 | **High** | `verify` / `inspect` crash on an encrypted PDF; the traceback exits 1, which looks like INVALID |
| QA-04 | Medium | `-q`, `--json` (and `--home`) are accepted only before the subcommand; README examples fail |
| QA-05 | Medium | INVALID results say the key is "(NOT trusted)" / `key_trusted: false` even when it is pinned |
| QA-06 | Medium | 16-bit RGB PNG silently reduced to 8-bit (gray 16-bit warns) |
| QA-07 | Medium | Non-Latin-1 names are erased from EXIF Artist/Copyright with no warning |
| QA-08 | Medium | Corrupt *unsigned* file → `INVALID (MALFORMED) malformed signature`, exit 1 instead of error 5 |
| QA-09 | Low | Damaged PNG pixel data reports "malformed signature: PNG CRC error" instead of MODIFIED |
| QA-10 | Low | Hebrew name in the image watermark drawn left-to-right (no bidi), so it reads reversed |
| QA-11 | Low | Global-flag inconsistencies: `--json pubkey` ignored; `-q pubkey` still prints instructions; `sign --json` is a list for one file while `verify --json` is an object; sign JSON has no `warnings` |
| QA-12 | Low | Error messages leak internals / duplicate the file name (`<_io.BytesIO object at 0x…>`, `fake.jpg: fake.jpg: unsupported…`) |
| QA-13 | Low | PDF: an existing XMP `dc:description` is replaced by docinfo `/Subject` |
| QA-14 | Low | `inspect` text "header" omits wrapped notice lines (keeps only lines with ©/Contact/Signed) |
| QA-15 | Low | `config.toml` (contains the phone) is created 0644; `.sig` sidecars are 0600 although they are meant to be published |
| QA-16 | Low / doc | Progressive JPEG re-encoded as baseline; encrypted-PDF error lacks the `--sidecar-only` hint that AD-12 asks for |

### QA-01 — revocation lost on `trust add` (High, security)
Repro (verifier home):
```sh
sign-artifacts trust add keys-after-revocation.json   # key shows "revoked"
sign-artifacts verify old.signed.txt                   # INVALID (KEY_REVOKED), exit 1
sign-artifacts trust add me.pub                        # or the older keys.json without the revocation
sign-artifacts trust list                              # key now "active"
sign-artifacts verify old.signed.txt                   # VALID, exit 0
```
Expected: revocation is sticky. Adding a source that lacks revocation data (or has an older
`valid_to`) must never clear `revoked`/`valid_to`; at most it warns. Actual: `TrustStore.add`
replaces the record. A verifier who re-imports a cached or mirrored old key file, or the
attacker's copy of the original `.pub`, gets a compromised key re-trusted.
Test: `test_trust_add_does_not_unrevoke`.

### QA-02 — encrypted PDF with `--sidecar-only` crashes (High)
Repro: `sign-artifacts sign encrypted.pdf --sidecar-only` → `pikepdf._core.PasswordError` traceback
from `pipeline._self_verify → verify_bytes → PdfHandler.extract_signature`, exit 1, no `.sig`.
Expected: sidecar-only never parses the format (FR-11: "A sidecar signature verifies for every
supported type"; README Limitations: "Use `--sidecar-only` for these"). Encrypted PDFs have
no supported route at all today. Test: `test_encrypted_pdf_sidecar_only`.

### QA-03 — verify/inspect crash on encrypted PDF (High)
Repro: `sign-artifacts verify encrypted.pdf; echo $?` → traceback, **exit 1**.
`--json verify` prints no JSON. `inspect` crashes the same way.
Expected: a clean `error:` line and exit 5 (or UNSIGNED / sidecar verification). Exit 1 means
INVALID by contract, so scripts misreport an encrypted file as tampered. Root cause:
`PasswordError` is not converted to a `SignArtifactsError`, and `verify` has no `handle_errors`
fallback. Test: `test_verify_encrypted_pdf_is_clean_error`.

### QA-04 — output flags only before the subcommand (Medium)
Repro: `sign-artifacts verify -q F` / `verify --json F` / `inspect --json F` / `sign --json F` /
`key list --json` / `verify F --home D` → "No such option", exit 2. `sign-artifacts -q verify F` works.
README line 98 (`verify --json report.signed.pdf`) and ARCHITECTURE §5 (`verify --pubkey keys.json --json`)
fail as written. Expected: accept `-q/--json` on each subcommand too (e.g. a shared decorator
that ORs into `State`), or fix the docs. Test: `test_output_flags_after_subcommand`.

### QA-05 — INVALID says pinned key is untrusted (Medium)
Repro: tamper one byte of a file signed with your own pinned key, then `verify` →
`key: ed25519:… (NOT trusted)`; JSON `key_trusted: false, key_status: null`.
Expected: trust lookup is reported independently of the hash result, e.g. `(trusted: "Test Author",
active)`. As it stands, users may think the problem is the key rather than the content.
Test: `test_invalid_result_reports_key_trust`.

### QA-06 — 16-bit RGB PNG silently downgraded (Medium)
Repro: sign a 16-bit/channel RGB PNG (IHDR `10 02`) → output IHDR `08 02`, no warning.
A 16-bit gray PNG warns "I;16 image converted to 8-bit RGBA". Expected: the same warning
(NFR-8 says PNG lossless), or refuse/keep 16-bit. Pillow decodes 16-bit RGB as 8-bit RGB, so the
mode check misses it; check IHDR bit depth instead. Test: `test_png16_rgb_warns`.

### QA-07 — non-Latin name blank in EXIF (Medium)
Repro: `init --name "יהודה טסט"`, sign a PNG/JPEG → EXIF Artist `' '`, Copyright `'(c) 2026  . All rights reserved.'`.
XMP still has the name. Expected: a warning, or a transliteration/UTF-8 fallback (EXIF 2.31
allows UTF-8 via XPAuthor/UTF-8 type 129). Today FR-7 silently loses the owner name in the
field most viewers show. Test: `test_hebrew_name_exif`.

### QA-08 — corrupt unsigned input reported as INVALID (Medium)
Repro: `verify corrupt.png` (truncated, never signed) → `INVALID (MALFORMED) … malformed signature:
PNG chunk length out of bounds`, exit 1. Same for a garbage `.pdf`. Expected (ARCH §4: exit 5 =
"unsupported or corrupt input"; FR-16): `error: …`, exit 5. A damaged download is not
evidence of tampering with a signature. Test: `test_corrupt_unsigned_input_is_error`.

### QA-09..QA-16 (Low)
- **QA-09:** a flipped byte inside IDAT of a signed PNG gives `INVALID (MALFORMED)` "malformed
  signature: PNG CRC error in b'IDAT' chunk". The result (INVALID) is right, but the explanation
  should be "file modified/damaged", not "malformed signature".
- **QA-10:** the watermark renders RTL names in logical order without bidi reordering. Either use
  `ImageDraw.text(..., direction="rtl")` with libraqm, or reorder; at minimum document it in Limitations.
- **QA-11:** `--json pubkey` prints ssh format; `-q pubkey` still prints the publishing text;
  `--json sign one-file` → list vs `--json verify one-file` → object; sign JSON lacks a `warnings` array.
  `inspect` accepts one FILE while `verify` accepts many.
- **QA-12:** `cannot parse PDF: stream <_io.BytesIO object at 0x1080ff650>: unable to find trailer…`;
  `error: fake.jpg: fake.jpg: unsupported file type…`.
- **QA-13:** for a PDF with XMP `dc:description="xmp desc"` and docinfo `/Subject="subj"`,
  the output XMP has `dc:description="subj"` (side effect of DV-22 `load_from_docinfo`).
- **QA-14:** `inspect` header lists only lines containing ©/`Contact:`/`Signed with`, so the
  wrapped lines of the extended statement are missing, and a body line containing © would be
  listed.
- **QA-15:** `config.toml` is 0644 while the home dir is 0700 (mitigated, but the phone is PII). Sidecar
  `.sig` files are 0600, so a web server or other users cannot read files meant for publication.
- **QA-16:** progressive JPEGs come back baseline (one re-encode is documented, the format change is
  not). The encrypted-PDF error says "not supported" without the `--sidecar-only` suggestion (AD-12),
  which in any case doesn't work yet (QA-02).

## 3. Things verified to work well
Hebrew/CRLF/BOM round trip; EOL normalisation; Unicode and space file names in sign, verify and `-r`;
EXIF orientation + GPS stripping + `--keep-exif`; re-sign without stacking; PDF incremental update
keeps forms, rotation, CropBox and docinfo; PDF/A warning; rotation/retire/revoke flows;
`--pubkey` isolation; multi-file exit severity; dry-run writes nothing; inputs never modified;
performance well under NFR-7 (≤ 0.9 s).

## 4. Recommendations
1. **Before release:** fix QA-01 (make revocation and `valid_to` monotonic in `TrustStore.add`;
   warn when the incoming record is "older"), and QA-02/QA-03 (map `pikepdf.PasswordError` to a
   `SignArtifactsError`; skip format parsing entirely for `--sidecar-only`; let verify use the
   sidecar for encrypted PDFs; wrap `verify` in an error handler so no traceback exits 1).
2. Fix QA-04 by accepting `-q/--json` on subcommands (or correct README §Verifying and ARCH §5).
3. Fix QA-05 and QA-08 so the exit-code and trust contract is unambiguous for scripts.
4. Add warnings for QA-06/QA-07. Document RTL names (QA-10) and the PDF Latin-1 limit next to each other.
5. Install `exiftool` and `qpdf` on the release machine and run the oracle tests (FR-7 is
   PARTIAL only because the oracle was not available). CI installs them on Linux only.
6. Remove the `xfail` markers in `tests/test_acceptance.py` as each bug is fixed (strict mode
   will flag them).

## Resolution status (2026-11-03)

All QA-01..QA-16 are fixed except QA-10, which is documented as a limitation in the README. Details are in the "Changelog: QA acceptance fixes" section of docs/ARCHITECTURE.md. QA-01 was fixed together with security finding M-2. All strict-xfail repros in tests/test_acceptance.py now pass and their markers have been removed. Suite: 294 passed, 5 skipped (exiftool and qpdf oracles not installed), ruff and mypy clean.

# sign-artifacts — Project Plan (MVP v0.1)

Source of truth: `docs/intents/initial.md`. Inputs: `docs/research/technical.md` (TR), `docs/research/legal.md` (LR). Architecture: `docs/ARCHITECTURE.md` (in progress, owned by the architect).
Status: **v0.1 implemented, security-reviewed and QA'd. See §10 for status.** Decisions in §7. User decisions D-1..D-4 are binding and take precedence over research recommendations.

## 1. Goal

A Python tool (packaged and managed with **uv**) that lets the owner **mark and sign** their own artifacts (text, image, PDF) with a copyright notice before distributing them, and lets anyone **verify** that a file was signed with the owner's key and not modified since.

Owner (from intent): Yehuda Korotkin, it.is.yehuda@gmail.com, 053-813-8891. These are default config values only, never in source (FR-1).

**What the tool does and does not prove (LR §1.1, §2.2):** copyright arises automatically in Israel; the tool creates **evidence and notice**, not rights. The visible name on the work triggers the authorship presumption (Copyright Act s. 64(1)) and undermines an "innocent infringer" defence (s. 58). The Ed25519 signature proves **integrity + possession of the key**, not authorship and not creation date. The tool's output and docs must not over-claim (NFR-11).

## 2. Scope

**In scope (v0.1)**
- Sign text (UTF-8 `.txt`, `.md`), images (JPEG, PNG; WebP via sidecar signature), and PDF.
- Images: visible notice on the image **and** standard copyright metadata (EXIF + XMP, PNG text chunks).
- Text / PDF: embedded copyright notice (PDF also gets Info + XMP metadata and a footer on every page).
- An embedded Ed25519 signature (sidecar `.sig` fallback via `--sidecar-only`), plus `verify` and `inspect`.
- Key generation, passphrase-protected storage, public key + fingerprint export for publishing.
- Privacy-safe defaults: phone off, EXIF GPS/serials stripped.

**Non-goals (v0.1)**
- Legal registration or legal advice. DRM / copy prevention (no legal benefit in Israel, LR §3).
- Trusted timestamps (RFC 3161 TSA / OpenTimestamps), PAdES / Adobe-recognized PDF signatures, X.509 / CA certificates, C2PA (D-4, §9).
- Robust invisible watermarks; perceptual-hash matching of re-posted images.
- Hebrew notices (D-3); TIFF/HEIC/GIF/Office/audio/video; GUI or web service.

## 3. Assumptions (confirmed, see §7)

- **A-1** A CLI (`sign-artifacts keygen|sign|verify|inspect|pubkey`) over an importable library (D-2).
- **A-2** **Ed25519** signatures (D-4), with verification needing only the public key.
- **A-3** Owner identity, license and preferences live in a user config file (`~/.config/sign-artifacts/config.toml`, honouring XDG). Defaults come from the intent, and nothing personal is in source or the repo.
- **A-4** Text means UTF-8 `.txt`/`.md`. Source-code comment-style blocks are a stretch goal (D-6). JSON, `.ipynb` and non-UTF-8 text are signed sidecar-only automatically, with a warning (AD-13).
- **A-5** Images mean JPEG and PNG with an embedded signature. WebP is signed sidecar-only in v0.1 (D-5).
- **A-6** Inputs are never modified by default. Output goes to `name.signed.ext` or `--out`.
- **A-7** Python ≥ 3.11 (required by pikepdf 10.x). macOS/Linux, Windows best effort.

## 4. Requirements

### Functional

| ID | Requirement | Acceptance criteria (testable) |
|----|-------------|--------------------------------|
| FR-1 | Configurable identity: name, email, optional phone, notice template, year/range, optional rights/verify URL. Name + email always embedded. Phone only with a per-run `--include-phone` (D-1). | Changing config changes newly signed output. Phone is absent from all output (visible + metadata) unless the flag is given. Grep test: no owner PII in the source tree outside default config and docs. |
| FR-2 | Key management: `keygen` creates an Ed25519 key stored as an **encrypted OpenSSH private key** (passphrase; env var / OS keychain / prompt). `pubkey` exports the public key (`ssh-ed25519` format) **and its fingerprint/key ID** for publishing (LR §2.2, §7.5). | Private key file mode 0600, unreadable without the passphrase. Existing key not overwritten without `--force`. `keygen` prints the fingerprint. `pubkey` output is accepted by `ssh-keygen -lf` and shows the same fingerprint. |
| FR-3 | **Notice wording** per LR §6. Default `© {year} {name}. All rights reserved.`. Extended statement (text header / PDF metadata): reproduction prohibited without permission + "verify with the author's public key: {url}" only when a URL is configured (D-12). English only (D-3). | Golden-file tests for the short and extended notice, with and without URL (no link sentence when empty). Year range rendered as `2024–2026`. |
| FR-4 | **Configurable license**: default "All rights reserved". Options are CC licenses (e.g. `CC BY 4.0`, `CC BY-NC-ND 4.0`) with URL, plus an optional AI/TDM reservation (`plus:DataMining`), off by default (LR §6, D-13). | The selected license appears in the visible/extended notice and in `xmpRights:UsageTerms`/`WebStatement`. The default output says "All rights reserved" with no TDM field. |
| FR-5 | Sign **text**: insert the visible notice header (after shebang/front-matter), plus a signature footer block (`-----BEGIN SIGN-ARTIFACTS SIGNATURE-----`). Canonicalization `text/v1` per TR §5.2 (BOM strip, EOL normalize, block removal). | Original content preserved apart from the added blocks. Original EOL style kept. CRLF↔LF conversion still VALID. Any content edit gives INVALID. |
| FR-6 | Sign **images**, visible notice: default bottom-right, semi-transparent with stroke, auto-scaled. Position/opacity/size configurable. Optional `tiled` mode (harder to crop, LR §7.1). `none` allowed. | Pixels in the notice region differ. Dimensions unchanged. EXIF orientation applied. ICC profile preserved. |
| FR-7 | Sign **images**, metadata: EXIF `Artist`/`Copyright`, XMP `dc:creator`, `dc:rights`, `xmpRights:Marked`, `xmpRights:UsageTerms`/`WebStatement`, PNG `iTXt`. No IPTC-IIM in v0.1 (D-11). | `exiftool` reads owner + notice + license from every listed field for JPEG and PNG. |
| FR-8 | **Strip privacy-sensitive EXIF by default**: GPS, camera/lens serials, device owner name. `--keep-exif` opts out. Warn when GPS was present (LR §5). | Output has no GPS*/SerialNumber/OwnerName tags by default. A warning is printed when the input had GPS. With `--keep-exif` the tags are retained. |
| FR-9 | Sign **PDF**: Info + XMP metadata (author, rights, marked, license), a small footer notice on every page (D-7), honouring `/Rotate` and CropBox. The signature is appended as a single incremental update (TR §4.4). | Metadata visible in a standard viewer/exiftool. Footer on every page. Original page content otherwise intact. The file opens in standard viewers. |
| FR-10 | PDF edge cases: refuse encrypted PDFs (unless a password is given) and PDFs that already carry digital signatures (would break them), suggesting `--sidecar-only` (AD-12). | Clear error, non-zero exit, no output for each case. |
| FR-11 | **Signature binding**: sign a canonical statement (author, email, key_id, created, format, canon id, content SHA-256, notice, license) with domain separation. Embed exactly one container: text footer / PNG `iTXt` / JPEG `APP11` / PDF incremental update. `--sidecar-only` writes `file.ext.sig` instead. Sidecar-only is automatic, with a warning, for WebP, JSON, `.ipynb` and non-UTF-8 text (AD-13). Unknown binary types are refused unless `--sidecar-only` is given explicitly. | Removing the container gives back exactly the hashed bytes. A sidecar signature verifies for every supported type. JSON/ipynb/non-UTF-8 input → sidecar + warning, input unchanged. Unknown binary without the flag → error; with the flag → VALID sidecar. |
| FR-12 | `verify <file>` checks against **pinned trusted keys** (config or `--pubkey FILE`), never the key embedded in the file. Results: `VALID` (exit 0), `INVALID/MODIFIED`, `UNTRUSTED KEY`, `UNSIGNED` (distinct non-zero exits). `--json` gives machine-readable output. Verification needs no private key. | Untouched → VALID. One flipped byte → INVALID. Different key → UNTRUSTED KEY. Plain file → UNSIGNED. Runs on a machine with the pubkey only. |
| FR-13 | `verify` output is **explanatory** (LR §7.12): prints hash, key ID/fingerprint, signer, signing time (labelled "claimed by signer"). On INVALID, explains that any re-save or metadata stripping (e.g. social media) breaks the signature. | Output snapshot tests per result type. |
| FR-14 | `inspect <file>` shows the embedded notice, metadata, license, key ID and claimed time without verifying. | Works on signed files of every type. |
| FR-15 | Re-signing an already signed file replaces the existing container (no stacking). | Signing twice → exactly one container, VALID. |
| FR-16 | Unsupported/corrupt input fails clearly. | Clear error, non-zero exit, no output file. |
| FR-17 | *(Stretch)* Local append-only **signing log** (file, hash, date, license, key ID) as dated evidence (LR §4, §7.6). | Each `sign` appends one record. Log is never rewritten. |
| FR-18 | *(Stretch)* Batch: multiple files / directory. | N inputs → N outputs + summary. |

### Non-functional

| ID | Requirement | Acceptance criteria |
|----|-------------|---------------------|
| NFR-1 | uv-managed project (`pyproject.toml`, `uv.lock`, `src/` layout). | Fresh clone: `uv sync && uv run sign-artifacts --help` works. |
| NFR-2 | Tool licensed **MIT**. Runtime deps permissive only, no GPL/AGPL (D-9). | `LICENSES` table of deps in docs. CI license check fails on GPL/AGPL. |
| NFR-3 | Private key never embedded, logged, printed, or committed. Passphrase-encrypted at rest. | Tests assert key bytes are absent from outputs/logs. `.gitignore` covers key paths. |
| NFR-4 | Privacy defaults: phone off (D-1), GPS/serials stripped (FR-8), identity only in local config. | Covered by FR-1/FR-8 tests. |
| NFR-5 | Non-destructive: input hash unchanged unless `--in-place`. | Test. |
| NFR-6 | Quality: pytest suite per type × verify result, tamper tests, EOL round-trip. ruff + mypy in CI. exiftool/qpdf used as test oracles only (not runtime deps). | CI green. Coverage ≥ 80% on core. |
| NFR-7 | Performance: 20 MB image or 100-page PDF signs/verifies in < 5 s on a laptop. | Benchmark test. |
| NFR-8 | Image fidelity: JPEG quality 95 by default (one lossy re-encode, documented). PNG lossless. ICC preserved. | Documented. PNG pixels unchanged outside the notice region. |
| NFR-9 | Input content in any Unicode (incl. Hebrew) is preserved. Notices are English (D-3). A bundled permissive font (e.g. DejaVu/Noto) is used for the watermark. | Hebrew-content text/PDF signs and verifies VALID. Font license documented. |
| NFR-10 | README: install, keygen, publishing pubkey + fingerprint, sign, verify, key rotation, limits. | Covers every CLI command. Reviewed by PM. |
| NFR-11 | **No over-claiming** (LR §7.9): docs and CLI state that signing proves integrity + key possession, not authorship or date, and that copyright exists without the tool. Not legal advice. | Wording check in PM review (T-15). |

## 5. Tech stack (from TR §7; final choice by architect)

| Concern | Choice | License (to confirm in T-5) |
|---|---|---|
| CLI | `click` (AD-10, instead of typer) | BSD-3 |
| Crypto | `cryptography` 50.x + `bcrypt`; `hashlib` SHA-256 | Apache-2.0/BSD |
| Passphrase | env var → `keyring` (optional) → `getpass` | MIT |
| Images | `Pillow` 13.x (watermark, EXIF, XMP, PNG iTXt); JPEG APP11 / PNG chunk handling in stdlib | MIT-CMU |
| PDF | `pikepdf` 10.x (metadata, footer overlay) + `pypdf` 6.x (incremental append) | MPL-2.0 / BSD |
| Config | TOML (`tomllib`, `tomli-w`) | stdlib / MIT |
| Tests | `pytest`; exiftool, qpdf as oracles (dev only) | — |
| Avoid | PyMuPDF (AGPL), piexif (unmaintained), python-xmp-toolkit (system lib), **pyexiv2 (GPL, conflicts with D-9; IPTC skipped per D-11)** | — |

## 6. Phases & backlog

| Phase | Exit criteria |
|---|---|
| P0 Research | **Done.** TR + LR complete, decisions recorded. |
| P1 Architecture | `ARCHITECTURE.md` approved by PM: modules, statement format, per-format container + canonicalization, key/trust store, CLI + exit codes, deps with licenses. |
| P2 Implementation | All FR-1..FR-16 green. |
| P3 QA & release | Test matrix + README + PM acceptance review, tag `v0.1.0`. |

| # | Task | Owner | Depends |
|---|------|-------|---------|
| T-1/T-2 | Technical + legal research | Research / Legal | **done** |
| T-3 | User decisions | PM | **done** |
| T-4 | Architecture doc (incl. FR-11 binding, trust store, verify contract) | Architect | — |
| T-5 | Dependency selection + license audit (D-9) | Architect | T-4 |
| T-6 | Scaffold uv project, config loader, CI (ruff, mypy, pytest, license check) | Developer | T-4 |
| T-7 | Key management: keygen, encrypted storage, pubkey/fingerprint export, trusted-keys pinning (FR-2) | Developer | T-6 |
| T-8 | Signature core: statement, sign/verify, sidecar `.sig` (FR-11/12) | Developer | T-7 |
| T-9 | Notice + license templating (FR-3/4) | Developer | T-6 |
| T-10 | Text handler (FR-5) | Developer | T-8, T-9 |
| T-11 | Image handler: watermark, metadata, EXIF stripping, PNG/JPEG containers (FR-6/7/8) | Developer | T-8, T-9 |
| T-12 | PDF handler: metadata, footer, incremental signature, edge cases (FR-9/10) | Developer | T-8, T-9 |
| T-13 | `verify` / `inspect` UX, exit codes, `--json`, explanations (FR-12..15) | Developer | T-10..T-12 |
| T-14 | Test matrix: types × results, tamper, EOL, privacy, Hebrew content | QA | T-10..T-13 |
| T-15 | README + no-over-claim wording review (NFR-10/11) | Developer + PM | T-13 |
| T-16 | Acceptance review, release v0.1.0 | PM + QA | T-14, T-15 |
| T-17 | *(Recommended, outside code)* Israeli IP lawyer review of notice wording and evidentiary claims | User / Legal | — |

## 7. Decisions

**User decisions (binding for v0.1)**
- **D-1 Phone:** off by default, opt-in per run (`--include-phone`). Name + email always embedded. *Note: LR §5 suggests making email optional or preferring a contact URL. D-1 stands. An optional rights URL is supported in addition (FR-1).*
- **D-2 Interface:** CLI + library.
- **D-3 Notice language:** English for v0.1. Hebrew deferred.
- **D-4 Proof:** self-generated Ed25519 key only. No TSA, no PAdES in v0.1. *Note: LR §4 ranks a trusted timestamp as strong date evidence and recommends it. It is kept as top future work (§9) per D-4.*

**Orchestrator defaults (default, user may override)**
- **D-5 Images:** JPEG + PNG (embedded signature). WebP signed sidecar-only in v0.1.
- **D-6 Text:** UTF-8 plain text + Markdown. Code-comment style is a stretch goal.
- **D-7 PDF notice:** small footer on every page.
- **D-8 Image notice:** bottom-right, semi-transparent, auto-scaled, configurable. `tiled` mode available but not default.
- **D-9 License:** MIT. No AGPL/GPL deps.
- **D-10 Public key:** exported with fingerprint to a file for publishing (README/website/GitHub `.keys`). Rotation documented. Old keys stay in the trusted-keys list to verify older files.
- **D-11 (Q-11) IPTC:** no IPTC-IIM in v0.1; XMP + EXIF only. A hand-written IIM (JPEG APP13) writer is future work.
- **D-12 (Q-12) Pubkey/verify URL:** optional config field, empty by default. When empty, the extended notice omits the "verify with the author's public key" sentence.
- **D-13 (Q-13) License:** "All rights reserved" by default. AI/TDM reservation configurable, **off** by default.

**Accepted architect decisions:** AD-12 (FR-10 suggests `--sidecar-only`), AD-13 (automatic sidecar-only with warning for JSON/ipynb/non-UTF-8 text; unknown binaries need explicit `--sidecar-only`). See `ARCHITECTURE.md`.

No open questions remain for v0.1.

## 8. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Social platforms strip metadata and re-encode; any re-save breaks the signature (TR §3.5). | Embedded proof lost in the wild. | Visible notice is the primary protection. Keep originals + sidecar `.sig`. `verify` explains the failure (FR-13). |
| Self-generated key not linked to legal identity; "secure signature" status untested in court (LR §2.2). | Weaker evidence. | Publish pubkey + fingerprint early in several dated places (D-10). Future: TSA, PAdES with certified cert. |
| Signature doesn't prove creation date or authorship (LR §2.2, §4). | Over-reliance by user. | NFR-11 wording. Keep source files/RAWs. Signing log (FR-17). TSA in §9. |
| Users trust the key embedded in the file. | Forged "VALID". | Verify only against pinned keys (FR-12). |
| Visible corner notice easily cropped. | Notice removed. | `tiled` option (FR-6). Metadata as second layer. Removal may infringe the s. 46 attribution right (LR §3). |
| Israel has no CMI-removal offence (LR §3). | Limited remedy for stripping metadata. | Use standard XMP/EXIF so US §1202 / EU Art. 7 apply abroad. Rely on moral rights + s. 56/58 locally. |
| PII leakage: email always embedded (D-1); EXIF GPS/serials. | Spam, location exposure. | Phone opt-in, GPS/serial stripping (FR-8). Email accepted by user. |
| PDF edge cases (encrypted, already signed, rotated pages, incremental parsing). | Broken PDFs / false results. | FR-10 refusals, `--sidecar-only` fallback, test corpus. |
| Dependency license conflicts with MIT (e.g. pyexiv2 GPL, PyMuPDF AGPL). | Licensing violation. | Stack in §5, CI license check (NFR-2), D-11. |
| Private key loss or compromise. | Can't sign / forged signatures. | Passphrase encryption, 0600, offline backup advice, rotation + trusted-keys list. |
| **Legal research not verified against current statute text.** LR used the 2008 ACUM translation (s. 64 gained a para. (4) in 2011, not reviewed). Electronic Signature Law points come from secondary sources. | Notice wording or claims may be inaccurate. | **Recommend review by an Israeli IP lawyer** (T-17) before relying on the tool in a dispute. Docs carry a "not legal advice" disclaimer. |

## 9. Future work (post v0.1)

- **v0.2:** RFC 3161 trusted timestamps (configurable TSA, e.g. FreeTSA) / OpenTimestamps. PAdES via pyHanko (P-256 cert, optionally a certified Israeli cert). Embedded WebP container. Key rotation/revocation list (`keys.json`). SSHSIG/minisign sidecar export. Hebrew/bilingual notices (libraqm, Hebrew font). Code-comment text blocks. Hand-written IPTC-IIM writer (JPEG APP13).
- **v0.3+:** C2PA manifests (with a trust-list cert), perceptual-hash matching, robust invisible watermark, public signing log / transparency log, hardware keys, more formats.

## 10. Status (v0.1.0 — 2026-11-03)

**Summary.** v0.1 is implemented. Security review (`docs/SECURITY_REVIEW.md`): all Critical/High/Medium/Low findings are fixed. QA (`docs/QA_REPORT.md`): QA-01..QA-16 are fixed except QA-10, which is documented. Final suite: **294 passed, 5 skipped** (the exiftool/qpdf oracles), ruff + mypy clean. Release notes: `docs/RELEASE_NOTES_v0.1.md`.

**Tasks**

| Task | Status |
|---|---|
| T-1..T-3 research + decisions | Done |
| T-4/T-5 architecture + dependency/license audit | Done (`ARCHITECTURE.md`, AD-1..AD-15, DV-*) |
| T-6..T-13 implementation | Done |
| T-14 test matrix | Done (`tests/test_acceptance.py` plus unit/property tests) |
| T-15 README + no-over-claim wording | Done |
| T-16 acceptance review | Done. Release is conditional on the residual risks below. |
| T-17 lawyer review | **Pending** (user action) |

**Requirements**

| Status | Requirements |
|---|---|
| Met | FR-1..FR-6, FR-8..FR-18 (incl. stretch FR-17 signing log, FR-18 `-r` batch); NFR-1..NFR-8, NFR-10, NFR-11 |
| Met, oracle not run | **FR-7** image metadata: verified with Pillow/pikepdf only. The exiftool oracle has never been run. |
| Met with documented limit | **NFR-9** Unicode: content in any language is preserved. RTL names render reversed in the image watermark (QA-10). The PDF footer is Latin-1 only, and EXIF falls back to "(see XMP dc:creator)" for non-Latin names. |

Delivered beyond plan: code-comment text styles (D-6 stretch), a `tiled` watermark, key rotation/retire/revoke, and `trust add/list/remove` with keys.json.

**Residual risks (open at release)**

| # | Risk | Action |
|---|---|---|
| R-1 | exiftool/qpdf oracle tests (5 skips) have **never run**, and the CI workflow (`.github/workflows/ci.yml`) has **never executed**, because the repo has no commits or remote yet. | Push the repo and confirm CI is green on Linux (where the oracles are installed). Or install exiftool + qpdf locally and run `uv run pytest`. |
| R-2 | Bundled DejaVu Sans font provenance is not verified. | Re-download from the official DejaVu release, compare the checksum, and record the source URL + SHA-256 next to `LICENSE-DejaVu.txt`. |
| R-3 | PDF verification relies on a byte-exact incremental tail written by pikepdf/qpdf. A pikepdf upgrade could change the output and break signing self-verify, or the tail format. Current range: `pikepdf>=9,<11`. | Pin pikepdf to the tested minor (10.17.x) or add a golden-tail regression test, and re-test before widening. |
| R-4 | Security Info items open: **I-1** PNG/JPEG container position is malleable; **I-2** text canonicalization accepts lone CR; **I-6** signing log not tamper-evident and stores absolute paths; **I-7** loose typing in keys.json parsing (fails safe); **I-8** dependency floors and no `pip-audit` in CI. | Schedule for v0.2 (below). None affect a VALID/INVALID verdict on unmodified files. |
| R-5 | Legal points not checked against current statute text: Copyright Act s. 64 has a 2011 amendment (para. 4), and the Electronic Signature Law points come from secondary sources. | T-17: Israeli IP lawyer review of the notice wording and of the README's legal claims. |
| R-6 | Inherent limits: metadata stripping and re-encoding by platforms; a self-generated key is not tied to legal identity; no proof of date. | Documented in the README. Publish the public key + fingerprint early (D-10). TSA in v0.2. |

**Recommended next steps (v0.2)**
1. Close R-1..R-3 before announcing v0.1: first commit and push, green CI with oracles, font checksum, pikepdf pin.
2. Trusted timestamps (RFC 3161, configurable TSA, e.g. FreeTSA) stored with the signature. This is the biggest evidentiary gain (LR §4).
3. Security hardening: fix the container position (I-1), reject lone CR (I-2), hash-chain the signing log and store relative paths (I-6), strict keys.json types (I-7), raise dependency floors and add `pip-audit` to CI (I-8).
4. Hebrew/RTL support: bidi watermark via libraqm (QA-10), Hebrew notice text, and a Unicode PDF footer font (D-3 follow-up).
5. Optional PAdES via pyHanko for Adobe-visible PDF signatures. Embedded WebP container. SSHSIG export for verification with `ssh-keygen -Y`.
6. Publish the owner's public key (website/GitHub) and set `notice.verify_url` (D-12).

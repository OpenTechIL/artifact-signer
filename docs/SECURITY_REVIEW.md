# Security review: sign-artifacts 0.1.0

Date: 2026-11-03. Scope: `src/sign_artifacts/` (verifier, format handlers, key handling, CLI), checked against `docs/ARCHITECTURE.md`. The review was done by reading the code and running proof-of-concept (PoC) scripts.

**Threat model.** An attacker wants a file they altered or forged to verify as VALID under the owner's key (or to look VALID to the person checking it). Or the attacker wants to steal or misuse the owner's private key.

**PoCs.** Every PoC uses a throwaway Ed25519 key and a temporary `SIGN_ARTIFACTS_HOME`. None of them reads `~/.config/sign-artifacts` or `tests/files/`, and none of them changes `src/`. The scripts and their exact output are in the reviewer's scratch directory (`.../scratchpad/secreview/poc*.py` and `poc*.out`). The code and output for each confirmed finding are reproduced below, so this file stands on its own.

## Summary

| # | Severity | Finding | PoC |
|---|----------|---------|-----|
| C-1 | **Critical** | Active content injected into the armor block of HTML, Markdown, CSS and JS/TS files still verifies VALID | **Confirmed** |
| H-1 | **High** | Terminal escape sequences in an attacker's statement can turn an `UNTRUSTED KEY` result into a fake `VALID` screen | **Confirmed** |
| M-1 | Medium | PDF: duplicate keys in the unsigned tail make other parsers (e.g. pypdf) see a forged Title/Author on a VALID file | **Confirmed** |
| M-2 | Medium | `trust add` silently clears a local revocation (rollback with a stale keys.json) | **Confirmed** |
| M-3 | Medium | Unbounded zlib decompression in the PNG verifier and `inspect` (1 MB file → 2 GB RAM) | **Confirmed** |
| M-4 | Medium | A retired key stays on disk; whoever steals it can back-date `created` and get VALID | **Confirmed** (behavior) |
| L-1 | Low | PDF: arbitrary unreferenced bytes or objects can be smuggled into the signed-file tail | **Confirmed** (not rendered by xref-honoring readers) |
| L-2 | Low | The filename/extension is not bound: a signed `.txt` renamed to `.html` or `.md` stays VALID | **Confirmed** |
| L-3 | Low | Tampering can be made to report UNSIGNED instead of INVALID | **Confirmed** |
| L-4 | Low | Passphrase handling: the env var leaks, the passphrase file's permissions are unchecked, unencrypted keys load silently | Theoretical (code reading) |
| L-5 | Low | The trust store, the root of verification, gets no permission or ownership check on load | Theoretical |
| L-6 | Low | Parser DoS surface: whole-file reads, PDFs parsed 3×, Pillow bomb warning only | Theoretical |
| I-1…I-8 | Info | Malleability (movable PNG/JPEG containers, text EOL/BOM), 64-bit key id, `--home` chmod, and more | Mixed |

Checked and found sound: domain separation, strict statement JSON, never trusting the embedded key, format/canon binding, PNG chunk and JPEG segment parsing, revoked-key semantics, and PDF `/Prev` and xref games (see "Things that held up").

---

## Critical

### C-1: Armor-block injection: active content in a VALID text file

**Where:** `armor.parse_lines()` (`armor.py`) silently ignores any `Key: value` line between `BEGIN` and `END` ("Unknown lines … are ignored"). `formats/text.py` `canon()` leaves the whole block out of the hash. In the wrapped comment styles, the block sits inside a host-language comment (`<!-- … -->`, `/* … */`). The attacker's ignored line can close that comment and add live content.

| Style | Injected armor line | Effect |
|---|---|---|
| `.html/.htm` (MARKUP) | `X: --><script>…</script><!--` | The browser runs the script |
| `.md` (MARKDOWN) | `X: --><h1>…</h1><!--` | Raw HTML in the rendered page (CommonMark / GitHub) |
| `.css/.scss/.less` | `X: */ body{display:none} /*` | New CSS rules |
| `.js/.ts/.mjs/.cjs/.jsx/.tsx` (`// `) | `// X: x console.log('…')` | U+2028 ends a `//` comment in ECMAScript. `canon` only splits on CR/LF |
| `.cs` | same, with U+2028/U+2029/U+0085 | C# also treats these as line terminators |

`.svg/.xml` are not exploitable this way: elements after the root element break the XML, so the injected markup does not render. `#`, `--` and other `//` languages (Python, shell, YAML, Go, Rust, Java, C) were not found exploitable.

**PoC** (`poc1_armor_injection.py`). Sign with the owner key, insert one line before `Signature:`, verify against a trust store holding only the owner key:

```
[html] VALID None | signer: Owner
[html] scripts a browser would run: ["document.title='PWNED'", '\n']
[md]   VALID None
[css]  VALID None
[js]   VALID None
[js]   node output: ['owner code', 'INJECTED CODE RAN']
```

**Impact:** anyone can add executable or visible content to an owner-signed web page, README, stylesheet or script, and the result verifies as VALID, "unmodified since signing", under the owner's key.

**Fix (do all of these):**
1. Make the armor grammar closed. Reject any line that is not `Version`, `Signer`, `Key-Id`, `Created`, `Statement:` plus continuation lines, or `Signature`. If a future field is needed, add it to the statement (which is signed), not the armor.
2. Better still: rebuild the expected block from the decoded token with `render_lines()` (plus prefix and wrapper) and require a **byte-exact** match of everything from `start` to EOF, allowing at most one trailing EOL. Then nothing in the unsigned region can vary.
3. In `_decode`/`_lines`, reject the block (and ideally the whole file) if it contains U+2028, U+2029, U+0085, VT, FF or other C0/C1 controls besides TAB. Check that each block line matches `^[ -~]*$` (printable ASCII; base64url and the fields are ASCII anyway).
4. Add a regression test per comment style that tries a comment-closing sequence.

---

## High

### H-1: Terminal escape injection spoofs the verdict

**Where:** `Statement.parse()` type-checks `license`, `notice`, `signer.*`, `filename`, `tool` and `ext` as strings but does not restrict their characters. `render_human()` and `summary_line()` print `signer` and `license` raw, including for **UNKNOWN_KEY**/INVALID results, where the statement is entirely attacker-chosen. `click.echo` strips ANSI codes only when stdout is not a terminal, so on a real TTY the codes run.

**PoC** (`poc2_terminal_spoof.py`). The attacker signs with their own key and sets `license` = `ESC[5A` + six lines rewritten with `ESC[2K` + `ESC[8m` (conceal the rest). The real CLI runs on a pty, and a small VT100 model shows the screen:

```
exit code: 4 (4 = UNTRUSTED KEY)
ESC bytes reached the terminal: True
---- what the victim sees ----
VALID  /var/folders/…/invoice.bin
  signer:    Owner <owner@example.invalid>
  key:       ed25519:22113401cec13244  SHA256:fG4I…  (trusted: "Owner", active)
  signed at: 2026-01-02T03:04:05Z (claimed by signer, not independently timestamped)
  sha256:    e0f2c887…  (detached/v1, sidecar)
  license:   All rights reserved.
  note:      Proves this file is unchanged since it was signed with this key.
             It does not prove authorship or creation date.
```

The exit code stays 4, so scripts are safe, but a person reading the output is fooled. A newline in `signer.name` alone can also fake extra lines. The armor `Signer:` check stops that for embedded text, but not for `license`/`notice`. `inspect` prints `notice` and `license` the same way.

**Fix:**
1. In `Statement.parse`, reject C0/C1 control characters, DEL, and bidi overrides/isolates (U+202A–U+202E, U+2066–U+2069) in every string field, recursing into `ext`. Use the same rule as `config._has_control`, plus bidi.
2. In addition, escape untrusted strings before printing (e.g. `repr`-style or `\x..` escaping) in `render_human`, `summary_line` and `InspectReport.render`.
3. Show non-VALID verdicts after the untrusted fields as well, or keep the verdict on the last line.

---

## Medium

### M-1: PDF tail duplicate keys: parser differential on a VALID file

**Where:** `pdf_incremental.validate_tail()` compares the tail's Info dictionary and trailer through pikepdf/qpdf only. For a duplicate dictionary key, qpdf keeps the **last** value. pypdf (and possibly other readers) keeps the **first**. `_TAIL_RE` accepts any bytes in `<<.*>>`.

**PoC** (`poc7_pdf_differential.py`). Prepend `/Title (FORGED TITLE) /Author (Mallory)` inside the unsigned tail Info object and fix `startxref`:

```
[info] verify: VALID | qpdf sees: ('Quarterly report (original)', 'Owner') | pypdf sees: ('FORGED TITLE', 'Mallory')
[root] verify: VALID | qpdf pages: 1 | pypdf pages: 1
```

A duplicate `/Root` in the trailer also verifies VALID (`poc6` (c)). pypdf still read the original catalog in that test, so a page-content takeover through `/Root` is **theoretical**. It would need a reader that takes the first key and an alternative catalog object.

**Fix:** stop parsing the tail leniently. Rebuild the exact tail bytes the writer would produce: `append_signature()`'s output, from the prefix plus the token, with `/ID` taken from the prefix. Then require `bp[length:] == expected`. This also closes L-1. If you keep the parser approach, at least reject duplicate keys and any byte outside a strict grammar for the Info object.

### M-2: `trust add` silently clears revocation (rollback)

**Where:** `TrustStore.add()` overwrites by `key_id`. `trust add` imports `revoked`/`valid_to` from whatever document it is given.

**PoC** (`poc4_keys.py` [4c]):

```
[4c] before: INVALID (revoked)
[4c] trust add stale keys.json: Trusted ed25519:e2c308c9b8062e4d (Owner)
[4c] after: VALID (revocation silently cleared)
```

An attacker holding a stolen key only has to get the victim to re-import an old `keys.json` or `.pub` (for example "here's my key again"). The revocation is then gone.

**Fix:** make revocation sticky. Once a key is revoked locally, never un-revoke it on import. Never widen `valid_to`, only narrow it. Warn on any change to an existing entry's status, and ask for an explicit `--allow-downgrade` flag. Consider signing `keys.json` with the active key and adding a monotonically increasing `serial`.

### M-3: Unbounded zlib decompression (PNG verify and `inspect`)

**Where:** `formats/png.py` `parse_itxt()` calls `zlib.decompress()` on any compressed iTXt. `extract_signature()` calls it on a `sign-artifacts` iTXt **before** rejecting `flag != 0`. `read_metadata()` (used by `inspect`) does the same for every iTXt.

**PoC** (`poc3_png_zlib_bomb.py`):

```
file size: 1019 KiB -> inflates to 1024 MiB
result: INVALID MALFORMED; 1.07s; peak RSS 2138 MiB
```

A 10–20 MB PNG takes tens of GB, enough to crash a verifier run in CI or on a server.

**Fix:** check `flag` before decompressing and never decompress the signature chunk. Elsewhere use `zlib.decompressobj().decompress(data, max_length=MAX)` and fail if `unconsumed_tail` is non-empty (e.g. a 1 MiB limit). Also reject a signature chunk whose length is above `MAX_TOKEN` before parsing.

### M-4: Retired keys stay on disk and can be used with a back-dated `created`

**Where:** `KeyStore.rotate()`/`retire()` keep `<id>.key`. `verify` checks `valid_to` against the signer-claimed `created`.

**PoC** (`poc4_keys.py`):

```
[4a] after rotate, old private key file still on disk: True
[4b] new content signed today with retired key, created back-dated: VALID key_status: retired
```

This is expected given the design, since timestamps are self-asserted. But it means a retired key is as valuable to a thief as an active key, and it stays on disk forever.

**Fix:** on `rotate`/`retire`, offer to delete the private key file securely (or by default, behind a `--keep-old-key` flag). Document that a leaked retired key must be **revoked**. In the long run, support RFC 3161 timestamps (the token's reserved third segment) so `created` can be proven.

---

## Low

### L-1: PDF: unsigned objects smuggled inside a VALID file

The greedy `(<<.*>>)` in `_TAIL_RE` accepts `…>>\nendobj\n5 0 obj …stream…endstream\nendobj\n99 0 obj\n<<…>>` inside the Info object. `poc6_pdf_tail.py` (b):

```
(b) hidden objects inside tail Info obj: VALID  | qpdf text: b'q\n BT … (ORIGINAL) Tj ET …' | EVIL bytes present in VALID file: True
    pypdf strict=False text: ORIGINAL
```

Readers that follow the xref ignore these objects. Readers in recovery/reconstruction mode, or polyglot tricks, could use them. At the least, a "VALID, unmodified" file carries arbitrary unsigned payload. **Fix:** the same as M-1 (a byte-exact expected tail).

### L-2: Filename and extension not bound

`verify` never compares `statement.filename` or the extension. `poc5_rename.py`:

```
notes.txt  VALID  | statement.filename = notes.txt | warnings: []
notes.md   VALID  | statement.filename = notes.txt | warnings: []
evil.html  VALID  | statement.filename = notes.txt | warnings: []
```

Owner-signed text such as `<img src=x onerror=…>` written as documentation becomes live HTML after a rename, and still verifies VALID. **Fix:** warn when the basename differs and **fail** (or show a loud warning) when the comment style differs from the one implied by `statement.filename`'s extension. Better: add `"style": "markup"` (comment style id) to the statement for text and check it.

### L-3: Tampering downgrades to UNSIGNED

Appending a normal incremental update that drops `/SignArtifactsSig` from the newest `/Info` (`poc6` (a)) gives `UNSIGNED`, while viewers show the EVIL page content. Text with data after the block also gives `UNSIGNED` (`poc8`). The visible footer still says "Verify: sign-artifacts". **Fix:** when the file contains sign-artifacts markers (`_MARKERS`, a `/SignArtifactsSig` key in any revision, or a BEGIN line not at the end), report `INVALID (SIGNATURE_REMOVED/MODIFIED)` instead of UNSIGNED.

### L-4: Passphrase sources and unencrypted keys

- `SIGN_ARTIFACTS_PASSPHRASE` is inherited by every child process, visible to same-user processes (`ps eww`, `/proc/*/environ`), and often ends up in shell history or CI logs. When it is set, the keyring is never tried. Fix: document it as CI-only, unset it after reading (`os.environ.pop`), and prefer the keyring or a passphrase file.
- `--passphrase-file` is read without a permission or ownership check, unlike the key file. Fix: apply `check_key_permissions`.
- `_load_private` accepts an unencrypted key silently every time it signs. The warning appears only at keygen. Fix: warn on every `sign`, or require a config opt-in.
- `keygen --passphrase-file` takes only the first line. A file whose first line is empty gives `b""`, which `_new_passphrase` rejects. OK.

### L-5: The trust store is not integrity-checked on load

`trusted_keys.json`, `state.json` and the `.pub` files are written with the default umask (0644) inside a 0700 directory. `TrustStore.load()` does no owner or mode check, and `--trusted-keys` accepts any path. If the config directory is created by something else, or is world-writable (for example under a shared `XDG_CONFIG_HOME`), anyone who can write it controls what verifies VALID. Fix: create these files 0600 and refuse to load the trust store if it, or its directory, is group- or world-writable or owned by another user.

### L-6: Parser DoS surface

`verify_file` reads the whole file into memory without a size cap. A PDF is opened by qpdf up to three times (extract, prefix, full). qpdf, written in C++, parses fully untrusted input. Pillow is not used in `verify`. During signing, `open_image` turns `DecompressionBombError` into an error, but images between `MAX_IMAGE_PIXELS` and 2× that only produce a warning. Fix: a configurable max input size, and `warnings.simplefilter("error", Image.DecompressionBombWarning)` during signing. For PDFs, prefer the byte-exact tail check from M-1, which needs only one qpdf parse, of the prefix.

---

## Info

- **I-1, container malleability (confirmed, `poc8`).** The PNG `sign-artifacts` iTXt and the JPEG APP11 segment can be moved within the header and the file stays VALID with different bytes. That is harmless for rendering, but the file hash is not unique. Fix (optional): require the container at the exact position the writer uses (before IEND, or right after the XMP APP1).
- **I-2, text canonicalization (confirmed, `poc8`).** CRLF, lone-CR, BOM and trailing blank lines are all normalized, by design. Lone CR counts as a newline, which hides lines in `cat` output only (for example `\r` overwrites). Consider rejecting a lone CR.
- **I-3.** A 64-bit `key_id` (truncated SHA-256) is used as the trust-store index. A collision would need a ~2^64 second-preimage plus the victim trusting the attacker's key, and verification uses the stored public key, so this is acceptable. Store and display the full SHA-256 fingerprint, which is already shown.
- **I-4.** `--home` / `SIGN_ARTIFACTS_HOME` gets `chmod 0700` on whatever directory is given (for example `--home ~`). Only chmod directories the tool creates.
- **I-5.** `TrustStore.save` and `_save_state` use a fixed `.tmp` name and `write_text`. They are safe inside a private directory, but should use `mkstemp` and `O_NOFOLLOW` like `atomic_write`.
- **I-6.** The signing log is append-only by convention but not tamper-evident, and it stores absolute paths. Consider hash-chaining entries.
- **I-7.** `parse_keys_document` uses `bool(item.get("revoked"))`, so the string `"false"` counts as revoked (fails safe), and `name`/`email`/`reason` are not type-checked. Use strict types.
- **I-8, dependencies.** The choices are reasonable: `cryptography` (Ed25519, OpenSSH keys; `bcrypt` is required by it for encrypted OpenSSH keys), Pillow (signing only), pikepdf/qpdf (signing and verifying PDFs). Ranges are bounded, and the lock has Pillow 13.0.0, pikepdf 10.17.0, cryptography 50.0.2. Raise the floors to known-patched releases (Pillow ≥ the latest security release) and run `pip-audit` in CI. qpdf is the main attack surface for untrusted input.

## Things that held up

- **Domain separation:** `sign-artifacts/v1\0` + statement bytes. Ed25519 is verified via `cryptography`.
- **Statement JSON:** strict. Duplicate keys, floats, NaN/Infinity, unknown keys and bool-as-int are rejected, and non-canonical base64url is rejected. `format`/`canon` must match the detected handler, and detached signatures hash the whole file.
- **The embedded key is never trusted:** lookup is by `key_id` and verification uses the stored key. A mismatched `pubkey`/`key_id` gives INVALID.
- **Revoked keys:** all signatures are INVALID, whatever the `created` date. Retired keys reject `created > valid_to` (see M-4 for the limits).
- **PNG:** strict chunk parsing (CRC, single IEND, no trailing data). A second SA chunk gives MULTIPLE_SIGNATURES, and any other added chunk gives HASH_MISMATCH.
- **JPEG:** the whole file is hashed except the single header APP11. Data after SOS/EOI and fake APP11s after SOS give HASH_MISMATCH.
- **Text:** two blocks give MULTIPLE_SIGNATURES. A block inside the content is not treated as the container. Header/footer armor fields are checked against the signed statement.
- **PDF:** a second incremental update, a changed `/Prev`/`/Size`/`/Root`/Info key, `/Encrypt` and trailing junk are all rejected or reported as not VALID. `/Prev` games are limited because the signed prefix is always a single, fully rewritten revision.
- **Displayed data:** what is displayed comes from signed data. Signer, notice and license shown for VALID results come from the signed statement (H-1 is about attacker statements under untrusted or invalid keys).
- **Private key files:** created `O_EXCL` 0600 and checked for mode and owner before loading. `Ed25519FileSigner` does not leak the key through repr or pickle. `atomic_write` uses `mkstemp`, `fsync` and `os.replace`.

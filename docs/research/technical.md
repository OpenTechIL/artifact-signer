# Technical Research — sign-artifacts

Date: 2026-11-03 · Source intent: `docs/intents/initial.md`
Scope: Python (uv) CLI that (a) stamps copyright notices/metadata onto the owner's text, image and PDF files, (b) cryptographically signs them, and (c) verifies that a file was signed by the owner (Yehuda Korotkin).

Package versions below were checked on PyPI on 2026-11-03.

---

## 0. TL;DR recommendations

- **Algorithm:** Ed25519 only, using `cryptography` (50.x). Don't add PyNaCl.
- **Key:** an ordinary **OpenSSH Ed25519 key**, encrypted with a passphrase (bcrypt KDF). Default location `~/.config/sign-artifacts/id_ed25519`. The passphrase can optionally live in the OS keychain via `keyring`. Publish the public key in `ssh-ed25519` format (repo README, website `/.well-known/`, GitHub). Anyone can verify, and the key works with `ssh-keygen -Y` too.
- **What gets signed:** a small canonical JSON *statement* (author, key id, timestamp, format, canonicalization id, SHA-256 of the canonical content). The statement is signed with a domain-separation prefix.
- **How content is bound:** the same rule for every format. The signed content is **the final file with the signature container removed**. The signature lives in its own container:
  - text: footer comment block
  - PNG: one `iTXt` chunk
  - JPEG: one dedicated `APP` segment
  - PDF: one appended incremental update

  Removing that container gives back the exact bytes that were hashed. A detached `.sig` sidecar is always available as a fallback.
- **Images:** a visible watermark with Pillow is the primary protection, because social platforms strip metadata. Also write EXIF `Artist`/`Copyright` plus XMP `dc:rights`/`dc:creator`/`xmpRights:Marked`.
- **PDF:** `pikepdf` for Info dict + XMP + the visible stamp. `pypdf` incremental-append for our Ed25519 signature. Real PAdES (`pyHanko`) is deferred to v0.2.
- **C2PA:** defer. `c2pa-python` 0.38.x works but is still 0.x. It needs X.509 chains, and self-signed certificates show as "untrusted" in every validator.
- **Privacy:** do **not** embed the phone number by default. Embed name + email only, configurable.

---

## 1. Cryptographic signing

### 1.1 Algorithm choice

| | Ed25519 | ECDSA P-256 | RSA-3072/4096 |
|---|---|---|---|
| Signature / pubkey size | 64 B / 32 B | ~72 B / 33–65 B | 384–512 B / ~400 B+ |
| Deterministic (no RNG at sign time) | **yes** | no (RFC 6979 optional) | PSS: no |
| Misuse resistance | high | nonce misuse risk | padding choices |
| Tool interop | minisign, signify, `ssh-keygen -Y`, age, Sigstore | X.509/PDF/C2PA, WebPKI | X.509/PDF everywhere |
| Acrobat PDF signature support | limited (PDF 2.0 / ISO 32002) | good | best |

**Pick Ed25519** for our own scheme. It is short enough to sit in a text footer, deterministic, and uses the same format as minisign and SSH signatures. ECDSA P-256 or RSA only matter if we later produce *standard* PDF (PAdES) or C2PA signatures, because Adobe and the C2PA trust lists expect them (see §4.3 and §3.5).

### 1.2 Libraries

- **`cryptography` 50.0.2**: `ed25519.Ed25519PrivateKey.generate()`, `.sign(data)`, `public_key().verify(sig, data)`. It also serializes OpenSSH keys and SSH public keys. This is the only crypto dependency we need.
- **PyNaCl 1.6.2**: works fine but duplicates `cryptography`. Skip it.
- **`bcrypt`**: required by `cryptography` to write *encrypted* OpenSSH private keys. Add it as a dependency.
- Hashing: `hashlib.sha256` from the stdlib. BLAKE2b is optional and not needed.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s

sk = Ed25519PrivateKey.generate()
pem = sk.private_bytes(s.Encoding.PEM, s.PrivateFormat.OpenSSH,
                       s.BestAvailableEncryption(passphrase))          # bcrypt KDF (needs `bcrypt`)
pub = sk.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH)  # b"ssh-ed25519 AAAA..."
sk2 = s.load_ssh_private_key(pem, password=passphrase)
```

### 1.3 Key storage

- **Default:** an encrypted OpenSSH private key file, mode `0600`, at `~/.config/sign-artifacts/id_ed25519` (honour `XDG_CONFIG_HOME`). Users can also point to an existing `~/.ssh/id_ed25519` with `--key`.
- **Passphrase sources, in priority order:**
  1. `SIGN_ARTIFACTS_PASSPHRASE` env var (CI)
  2. OS keychain via **`keyring` 25.7.0** (`keyring.get_password("sign-artifacts", key_id)`), which uses the macOS Keychain, Windows Credential Locker or Secret Service
  3. interactive `getpass`
- Do **not** store the raw private key itself in the keyring. Some backends have size limits, and the file is easier to back up.
- **Backup / rotation:** print the key fingerprint at `keygen`. Recommend an offline backup. The statement includes `key_id`, so rotation means publishing a new key with validity dates (a `keys.json` list of `{key_id, pubkey, valid_from, valid_to, revoked}`).
- **Key ID:** `ed25519:` + first 16 hex chars of SHA-256(raw 32-byte pubkey). Also show the standard `ssh-keygen -lf` SHA256 fingerprint.
- Hardware tokens (YubiKey via `ssh-keygen -t ed25519-sk`, PKCS#11) are deferred.

### 1.4 Public key distribution (third-party verification)

1. Embed `pubkey` and `key_id` in every signature block. This is only a convenience: **verification must check the key against a pinned/trusted key, not trust the embedded one**.
2. Publish the key in:
   - the project README / owner website at `https://<site>/.well-known/sign-artifacts.pub` or `keys.json`
   - GitHub (`https://github.com/<user>.keys` serves SSH keys; Ed25519 SSH keys are accepted)
   - optionally Keybase/social profiles
3. `verify` accepts `--pubkey FILE|URL`. It ships with the owner's key pinned in config (`~/.config/sign-artifacts/trusted_keys`), similar to an SSH `allowed_signers` file.
4. **Interop bonus:** because the key is an SSH key, a later version can export SSHSIG sidecars. Third parties can then verify with plain `ssh-keygen -Y verify -f allowed_signers -I it.is.yehuda@gmail.com -n sign-artifacts -s file.sig < canonical`.

### 1.5 Signed statement (what is actually signed)

```json
{"v":1,"alg":"ed25519","key_id":"ed25519:3f9a…","author":"Yehuda Korotkin",
 "email":"it.is.yehuda@gmail.com","created":"2026-11-03T10:15:00Z",
 "format":"png","canon":"bytes-minus-container/v1","hash_alg":"sha256",
 "content_hash":"<hex>","filename":"photo.png","notice":"© 2026 Yehuda Korotkin. All rights reserved."}
```

- **Serialization:** `json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8")`. This is close enough to RFC 8785/JCS when the input is only strings and ints. Avoid floats.
- **Signature input:** `b"sign-artifacts/v1\x00" + statement_bytes`. The prefix is domain separation, so a signature can never be replayed as something else.
- **Embedding:** store `base64(statement)` + `base64(sig)`. Verification checks the signature over the *stored* statement bytes and never re-serializes them, so canonical JSON is not needed at verify time.
- `filename` is informational. Verification must not fail if the file was renamed.

---

## 2. Binding a signature to content that also contains the signature

The problem: embedding metadata changes the file, so the signature cannot sit inside the bytes it signs.

| Strategy | Pros | Cons |
|---|---|---|
| **Detached sidecar** (`file.ext.sig`) | Trivial and exact (hash all bytes). Works for any format. Standard (minisign/GPG). | Gets separated from the file on distribution. |
| **Embedded, "bytes minus signature container"** (recommended) | Travels with the file. Exact byte binding. Simple verifier: remove one known container, hash, compare. | Needs a small format-specific container parser. Any re-save by another tool invalidates it (that is the point). |
| Embedded with a placeholder (PDF `/ByteRange` style) | The standard PDF approach. | Fiddly with generic writers. Only worthwhile through pyHanko. |
| Hash of decoded pixels (images) | Survives metadata rewrite/strip. | Doesn't survive recompression or resize. Decoder differences between libjpeg variants can change JPEG pixels. Metadata (the copyright notice) becomes unsigned. |
| Perceptual hash (pHash) | Survives recompression and resizing. | Not cryptographic proof, only "looks like". |

**Recommended pipeline for every format:**

1. Produce the final artifact: visible notice/watermark + copyright metadata. **All of this is signed.**
2. Serialize it to bytes `B`. `content_hash = sha256(canon(B))`, where `canon` is a format-specific function:
   - text: the normalization in §5
   - binary formats: identity
3. Build and sign the statement, then insert **exactly one** signature container into `B` → `B'`.
4. Verify:
   - locate the container in `B'` and remove it, giving `B`
   - recompute the hash and compare it with the statement
   - verify the Ed25519 signature
   - check `key_id` against the trusted keys
5. Optionally also include `pixels_sha256` (SHA-256 of `mode|w|h|raw RGBA bytes`) in image statements. If a platform strips metadata but leaves pixels untouched (rare, e.g. a lossless PNG re-wrap), `verify --sidecar` can still report "pixels match a signed original".
6. Always offer `--detached` to write `file.ext.sig` containing `{statement, sig}`. Detached mode hashes all of `B'`.

Re-signing should first strip any existing container. If a file has been edited after signing, report it as **TAMPERED/MODIFIED**, not as unsigned.

---

## 3. Images

### 3.1 Metadata standards (what to write)

| Standard | Fields | Notes |
|---|---|---|
| EXIF (TIFF tags) | `Artist` 0x013B, `Copyright` 0x8298, `ImageDescription` 0x010E | JPEG/WebP/TIFF, and PNG via `eXIf`. ASCII only (use "(c)" fallback or UTF-8 at risk). |
| IPTC-IIM | 2:80 By-line, 2:116 Copyright Notice, 2:110 Credit, 2:118 Contact | Legacy, but **Facebook/Instagram reportedly keep IPTC copyright/creator on some paths**. Needs exiv2/exiftool to write. |
| XMP | `dc:creator`, `dc:rights` (lang-alt), `xmpRights:Marked=True`, `xmpRights:WebStatement`, `xmpRights:UsageTerms`, `photoshop:Credit`, `Iptc4xmpCore:CreatorContactInfo/CiEmailWork` | The modern standard and UTF-8-safe. Embedded in JPEG APP1, PNG `iTXt` "XML:com.adobe.xmp", and WebP `XMP ` chunk. |
| PNG text chunks | `tEXt`/`iTXt`: `Author`, `Copyright`, `Description` | `iTXt` for UTF-8. Pillow `PngInfo.add_itxt()`. |

Write the same notice to EXIF + XMP, and to PNG text chunks for PNG. Add IPTC when using pyexiv2.

### 3.2 Libraries

- **Pillow 13.0.0** (Oct 2026): decode/encode, watermark drawing, EXIF via `Image.Exif()` (`exif[0x8298] = "..."`; `save(..., exif=exif)`), PNG text via `PngImagePlugin.PngInfo`. It can also pass an XMP packet on save for JPEG/PNG/WebP (`xmp=` parameter in recent Pillow, or for PNG an `iTXt` with key `XML:com.adobe.xmp`). Verify the exact kwarg against the 13.x docs during implementation.
- **pyexiv2 2.16.0** (Aug 2026): wraps exiv2 and ships binary wheels (macOS/Linux/Windows). Reads/writes EXIF/IPTC/XMP for JPEG/PNG/WebP/TIFF/HEIC. Use it if IPTC is wanted in v0.1. API: `with pyexiv2.Image(path) as img: img.modify_xmp({...}); img.modify_iptc({...})`.
- **piexif 1.1.3**: last release 2019, unmaintained. **Avoid.**
- **python-xmp-toolkit**: needs a system Exempi library. Avoid; build XMP packets as a string template instead (it's just RDF/XML).
- **exiftool** (Perl, via `PyExifTool` 0.5.6, last release 2023): the gold standard for reading and testing. Use it in **tests/dev** only, not as a runtime dependency.

### 3.3 Visible watermark (Pillow)

- `im = ImageOps.exif_transpose(Image.open(p))`, then convert to `"RGBA"`. Draw on a transparent overlay (`Image.new("RGBA", im.size, (0,0,0,0))`) and `Image.alpha_composite`.
- Text: `"© 2026 Yehuda Korotkin"`.
  - Font: ship a permissively licensed TTF (e.g. Noto Sans/DejaVu) in the package, then `ImageFont.truetype(font, size=int(min(w,h)*0.04))`. `ImageFont.load_default(size=...)` works as a fallback.
  - Size the text with `draw.textbbox`.
  - Hebrew/RTL text needs Pillow built with **libraqm** (`PIL.features.check("raqm")`). Keep the watermark Latin by default.
- **Modes:**
  - `corner`: bottom-right, semi-transparent white text with a dark stroke (`stroke_width`, `stroke_fill`), so it is readable on any background
  - `tiled`: diagonal repeated text at ~15–25% opacity, rotated via a separate layer; hard to crop out
  - default: `corner`, with `--watermark tiled|corner|none`
- **Preserve on save:**
  - the ICC profile (`icc_profile=src.info.get("icc_profile")`)
  - JPEG `quality=95`, `subsampling="keep"` not possible after edit, so use `0` or `2`
  - PNG compression
  - the original format
- JPEG watermarking forces one lossy re-encode. That is acceptable, but document it.
- Never overwrite the input by default. Write `name.signed.ext` (or `--out`).

### 3.4 Embedding the signature container in images

- **PNG:**
  - insert one `iTXt` chunk, keyword `sign-artifacts`, immediately before `IEND`; its value is a compact armored block
  - verifier: parse chunks (8-byte sig + `len|type|data|crc`), drop that chunk, re-serialize, hash
  - about 30 lines of stdlib code
- **JPEG:**
  - insert a dedicated `APP11` segment (`FF EB`, payload prefixed with `b"sign-artifacts\0"`) right after SOI/APP0/APP1; max 65 533 bytes, plenty
  - verifier: walk markers up to SOS, remove that one segment, hash
  - avoid putting the signature *inside* XMP, because removing an XMP property and re-serializing it is not byte-stable
- **WebP/TIFF/HEIC/GIF/others:** v0.1 uses the detached sidecar only. Embedding in a WebP RIFF chunk is easy (custom FourCC + fix RIFF size) and can come in v0.2.

### 3.5 Metadata stripping by platforms (threat reality)

- **Strip most metadata, recompress, and often resize:** Facebook, Instagram, X/Twitter, WhatsApp, Telegram (when sent as a "photo"), Signal and Discord. Some (Facebook/Instagram) reportedly retain IPTC copyright/creator fields, inconsistently.
- **More often preserve metadata:** Flickr, 500px, Google Photos originals, email attachments, Telegram/Slack "as file", direct download links, GitHub.
- **Consequence:**
  - the **visible watermark is the only protection that reliably survives social media**
  - embedded signatures prove authorship for files distributed **as files**
  - for "is this re-posted JPEG mine?", the defensible answer is "verify against my original + its sidecar", optionally with a perceptual-hash similarity report (`imagehash`, v0.3, explicitly *non*-cryptographic)
- Invisible/robust watermarking (e.g. `invisible-watermark` DWT-DCT, or TrustMark from Adobe's CAI) survives recompression. It is a v0.3+ idea and not proof of authorship by itself.

### 3.6 C2PA (Content Credentials)

- **`c2pa-python` 0.38.2** (2026-10-26): Python ≥3.10, bindings over the Rust `c2pa-rs`, with prebuilt wheels per platform.
  - API: `Builder(manifest_json)`, `builder.sign(signer, mime, src, dst)`, `Reader(path)`, with `Signer`/callback signers
  - supports ES256/384/512, PS256 and Ed25519
- **Maturity:**
  - actively released (roughly monthly) but still **0.x with API churn** between minors
  - the C2PA spec itself is 2.x
  - adoption is growing (Adobe, LinkedIn, Google Pixel/Photos, Cloudflare, OpenAI images)
- **Self-signed certs:**
  - c2pa-rs requires an X.509 chain with specific EKU/basic constraints
  - self-signed works for *signing*
  - every public validator (contentcredentials.org/verify, LinkedIn, Adobe) shows the signer as **unknown/untrusted**; the C2PA Trust List requires a CA-issued cert from an approved CA (paid; e.g. via providers in the Conformance program)
  - so v0.1 gets no third-party trust benefit, only a standard container
- **Also:**
  - metadata stripping by social platforms removes C2PA manifests too, unless the platform supports it or soft-binding/watermark recovery is used
  - the wheel size is large
- **Verdict:** not for v0.1. In v0.2+, add an optional extra `sign-artifacts[c2pa]` with a local test CA (root → signing cert, ES256). Map our author/notice into the `stds.schema-org.CreativeWork` + `c2pa.actions` assertions. Revisit if the owner obtains a trust-list cert.

---

## 4. PDF

### 4.1 Metadata

- **pikepdf 10.17.0** (wraps qpdf, Python ≥3.11) is the preferred writer.
  - `pdf.docinfo[Name.Author] = "Yehuda Korotkin"`, plus a custom key `/Copyright`
  - `with pdf.open_metadata(set_pikepdf_as_editor=False) as m:` then `m["dc:creator"] = ["Yehuda Korotkin"]`, `m["dc:rights"] = "© 2026 …"`, `m["xmpRights:Marked"] = "True"`, `m["xmpRights:WebStatement"] = url`
  - `open_metadata` keeps Info and XMP in sync
- **pypdf 6.21.4** (pure Python, Oct 2026) can do the same (`writer.add_metadata`, XMP support improved in 5.x/6.x). It also supports **incremental writes** (`PdfWriter(path, incremental=True)`), which we need in §4.4.

### 4.2 Visible notice / stamp

- **Option A (recommended):** build a one-page overlay PDF with the notice text and merge it onto every page.
  - pikepdf: `page.add_overlay(overlay_page, rect)` (or `add_underlay`)
  - draw the overlay with **pypdf + a minimal content stream** (Helvetica, standard-14 font, no embedding needed for Latin text)
  - or use `reportlab` (heavier dependency; needed for Unicode/Hebrew with embedded TTF)
  - default: footer line on every page, e.g. "© 2026 Yehuda Korotkin · it.is.yehuda@gmail.com · signed – verify with sign-artifacts". Optional diagonal watermark.
  - handle `/Rotate` and non-zero `MediaBox`/`CropBox` origins, and use `CropBox` for placement
- **Option B:** add a cover/last page with the copyright statement (`--notice-page`). It is less intrusive to existing layout.

### 4.3 Real PDF digital signatures (PAdES) — pyHanko

- **pyHanko 0.38.0** (2026-10-17), with `pyhanko-certvalidator`.
  - Supports PAdES B-B/B-T/B-LT/B-LTA, RFC 3161 timestamps, visible signature appearances, incremental updates, validation, and modification analysis (DocMDP).
  - Signers: `signers.SimpleSigner.load(key, cert)`, PKCS#11, PKCS#12.
  - `signers.sign_pdf(PdfFileWriter, PdfSignatureMetadata(field_name="Sig1"), signer)`
- **Pros:**
  - Acrobat/Reader and other viewers show a signature panel and detect post-signing edits
  - the standard is legally meaningful (eIDAS context)
  - free RFC 3161 TSAs (e.g. freetsa.org) give a trusted signing time, which is valuable evidence for copyright
- **Cons:**
  - needs an **X.509 certificate**; self-signed shows in Acrobat as "validity UNKNOWN / identity not verified" unless the reader manually trusts the cert
  - Ed25519 PDF signatures (ISO 32002) are not universally supported by viewers, so use **ECDSA P-256 or RSA-3072** → a second key/cert to manage
  - a trusted identity needs an AATL/eIDAS cert (paid)
- **Verdict:** v0.2 opt-in `--pades`. Generate a self-signed P-256 cert with `cryptography.x509` (CN = Yehuda Korotkin, email SAN). Optionally sign that cert's fingerprint with the Ed25519 identity key, so our verifier can link the two. **Apply PAdES last**, after metadata, stamp and our own signature, because any later rewrite breaks it.

### 4.4 v0.1 PDF signature (own scheme, Ed25519)

1. Use pikepdf to apply the metadata and stamp, then `save(B)`. Use a normal full rewrite. Linearization is optional and off.
2. `content_hash = sha256(B)`, `signed_length = len(B)`, both included in the statement.
3. Use pypdf in incremental mode to append one update that sets Info `/SignArtifactsSig` (a text string with the armored `{statement, sig}`). It may also update XMP, but keep it to the single Info key. The result is `B' = B + incremental_update`.
4. **Verify:**
   - read `/SignArtifactsSig`
   - check that `B'[:signed_length]` hashes to `content_hash`
   - check that the remainder of the file is exactly **one** incremental section whose only change is that key (parse it with pypdf; a strict check can come in v0.2, and v0.1 at minimum checks the remainder starts right after `%%EOF` and contains no new page/content objects)
   - verify the Ed25519 signature
5. **Edge cases:**
   - inputs that are already signed (have `/AcroForm /SigFlags` or `/Perms`): refuse a full rewrite, because it would break existing signatures; offer `--detached` instead
   - encrypted PDFs: refuse unless a password is provided
   - fallback: `--detached` always works

---

## 5. Text files

### 5.1 Block format

Model it on PGP clearsign/SSH armor: plain-text markers, key-value headers, and base64 payloads. Comment-prefix each line according to file type so the file stays valid:

| Ext | Prefix/wrapper |
|---|---|
| `.py .sh .rb .yaml .toml .r` | `# ` |
| `.js .ts .java .c .go .rs .css` | `// ` (or `/* … */` for CSS) |
| `.md .html .xml .svg` | wrap in `<!-- … -->` |
| `.txt` and unknown | no prefix |
| `.json` | no comments are possible → **detached only** (or `--force-footer` breaks JSON) |

Header (visible notice; **part of signed content**), inserted after:

- a shebang line
- a PEP 263 encoding cookie
- a `<?xml …?>` declaration
- a YAML/TOML front-matter block in Markdown

```
# Copyright © 2026 Yehuda Korotkin <it.is.yehuda@gmail.com>. All rights reserved.
```

Footer (signature container; **excluded** from the hash):

```
# -----BEGIN SIGN-ARTIFACTS SIGNATURE-----
# Version: 1
# Signer: Yehuda Korotkin <it.is.yehuda@gmail.com>
# Key-Id: ed25519:3f9a1c0be2d47a91
# Created: 2026-11-03T10:15:00Z
# Statement: eyJ2IjoxLCJhbGciOiJlZDI1NTE5Iiwi…   (wrapped at 64 cols)
# Signature: 9mB0x…==
# -----END SIGN-ARTIFACTS SIGNATURE-----
```

Verification uses only `Statement` and `Signature`. The other header lines are human-readable copies, and `verify` checks that they match the statement, so nobody can display a fake signer.

### 5.2 Canonicalization (`text/v1`)

1. Decode as strict UTF-8. On failure, treat the file as binary → detached signature only.
2. Strip a leading BOM (U+FEFF).
3. Normalize line endings: `\r\n` and lone `\r` → `\n`. This survives Git `autocrlf` and Windows editors.
4. Remove the signature block: the lines from `BEGIN` to `END` marker inclusive, matched with the comment prefix stripped, plus the single blank separator line we add.
5. Strip trailing whitespace/newlines at end-of-file, then append exactly one `\n`.
6. **Do not** apply Unicode NFC, tab expansion, or per-line trailing-whitespace stripping. They change meaning (code, Markdown hard breaks), and editors rarely change them silently. Record the canon id `text/v1` in the statement so the rules can evolve.
7. Hash: `sha256(canonical.encode("utf-8"))`.

When writing the file, preserve the original line-ending style. Detect the dominant EOL and the presence of a BOM, and write the block using the same EOL.

---

## 6. Existing tools: learn from or reuse

| Tool | What to take |
|---|---|
| **minisign** (Frank Denis) | Ed25519. A *trusted comment* signed together with a global signature, which is the same idea as our statement. Small `.minisig` format, key ID. A `--minisign` sidecar export is possible later (Python implementations exist, e.g. `py-minisign`; check maintenance first). |
| **signify** (OpenBSD) | Minimal Ed25519, `-----` free-form comment line, key files; proves "small and boring" works. |
| **`ssh-keygen -Y sign/verify`** (SSHSIG) | Namespaces, `allowed_signers` (identity → key), reuses SSH keys, and GitHub hosts pubkeys. **Best interop target**: our OpenSSH key format makes SSHSIG export ~50 lines. |
| **GPG clearsign** | The armor convention (`-----BEGIN …-----`) and dash-escaping lessons. Don't use GPG itself (heavy, web-of-trust UX). |
| **Sigstore** (`sigstore-python`, cosign) | Keyless OIDC signing + the Rekor transparency log, which gives public, timestamped proof of existence. Downside: it publishes the email to a public log, and its identity is an OIDC account, not our key. Possibly later, as `--transparency`. |
| **exiftool** | Reference reader/writer for EXIF/IPTC/XMP. Use it in tests to assert our metadata is readable by standard tools (`exiftool -Copyright -Artist -XMP-dc:Rights`). |
| **C2PA / c2patool / c2pa-python** | The industry provenance standard for media. v0.2+ (see §3.6). |
| **pyHanko** | PAdES done right; also study its incremental-update handling. |
| **RFC 3161 TSAs** (freetsa.org, DigiCert, Sectigo free endpoints) | Independent proof of *when* a file was signed, which matters for copyright disputes. pyHanko includes a client; `rfc3161ng` is an alternative. v0.2. |

---

## 7. Recommended stack for v0.1

| Concern | Choice (version) | Notes |
|---|---|---|
| Packaging | `uv` project, `src/` layout, `pyproject.toml`, Python ≥3.11 | 3.11 is required by pikepdf 10.x. Entry point `sign-artifacts`. |
| CLI | `typer` 0.27.x (or stdlib `argparse`) | Commands: `keygen`, `sign`, `verify`, `pubkey`, `inspect`. |
| Crypto | `cryptography` 50.x + `bcrypt` | Ed25519, encrypted OpenSSH key format. |
| Passphrase | `keyring` 25.7 (optional) + env var + getpass | |
| Images | `Pillow` 13.x | Watermark, EXIF, XMP, PNG iTXt. JPEG APP11 / PNG chunk containers in stdlib code. |
| Image IPTC (optional) | `pyexiv2` 2.16 | Only if IPTC is required in v0.1; otherwise v0.2. |
| PDF | `pikepdf` 10.17 (metadata/stamp) + `pypdf` 6.21 (incremental append) | Overlay drawn with a minimal content stream. |
| Text | stdlib | §5 canonicalization. |
| Config | TOML at `~/.config/sign-artifacts/config.toml` (stdlib `tomllib` to read; `tomli-w` to write) | Author, email, notice template, watermark mode, `include_phone=false`. |
| Tests | `pytest`, plus exiftool/qpdf in CI as oracles | Golden files; tamper tests (flip one byte → FAIL; strip metadata → UNSIGNED; edit Info → FAIL); EOL round-trip tests. |
| Supported formats v0.1 | `.txt .md` + common code/text extensions; `.png .jpg/.jpeg`; `.pdf`; anything else → detached `.sig` | |

**Verify output contract:** one of `VALID (signed by Yehuda Korotkin, key ed25519:…, 2026-11-03)` / `INVALID (modified after signing)` / `UNTRUSTED KEY` / `UNSIGNED`. Exit codes are 0 for valid and non-zero for every other result. Add `--json` for machine-readable output.

### Defer

| Item | Target |
|---|---|
| PAdES signatures via pyHanko + self-signed P-256 cert, RFC 3161 timestamps | v0.2 |
| C2PA manifests (`c2pa-python`, optional extra) | v0.2–v0.3, only if a trust-list cert is obtained |
| WebP/TIFF/HEIC/SVG embedded containers (sidecar until then) | v0.2 |
| IPTC via pyexiv2 (if not in v0.1) | v0.2 |
| SSHSIG / minisign sidecar export for verification with standard tools | v0.2 |
| Key rotation/revocation list (`keys.json`), hardware keys (`-sk`, PKCS#11) | v0.2+ |
| Perceptual-hash "probable match" for re-posted images; invisible robust watermark | v0.3 |
| Sigstore/Rekor transparency log | maybe; privacy tradeoff |
| Hebrew/RTL watermark text (needs Pillow + libraqm) | when needed |

### Open decisions for the owner

1. Should the phone number be embedded at all? Recommendation: no, keep it in config but off by default.
2. Default watermark style (corner vs tiled) and wording.
3. License statement: "All rights reserved" vs a CC license (CC BY-NC etc.). This affects `xmpRights:UsageTerms` and `WebStatement`.
4. Where the public key will be published (website / GitHub / README).

# sign-artifacts — Architecture (v0.1)

Status: **Draft for PM approval, rev 2** (reconciled with PROJECT_PLAN FR-1..18, NFR-1..11, D-1..D-13) · Date: 2026-11-03
Inputs: `docs/intents/initial.md`, `docs/PROJECT_PLAN.md` (FR/NFR, D-1..D-13 are binding), `docs/research/technical.md`, `docs/research/legal.md`.

This is the implementation blueprint. Where it disagrees with the research docs, this document wins. Architect decisions that go beyond the plan are marked **[AD-n]** and listed in §11.

---

## 0. Invariants (apply to all formats)

1. **Order of operations:** read → strip old signature (automatic if the input is already signed, FR-15) → **notice** → **metadata** → produce final bytes `B` → hash `canon(B)` → build and sign the statement → **embed the signature container last** → `B'` → self-verify `B'` in memory → write the output atomically.
2. **Signed content = final file minus our one signature container.** Everything a viewer sees, including the notice and all metadata, is covered by the signature.
3. **Exactly one container per file.** Zero containers means UNSIGNED. Two or more means INVALID.
4. **The embedded public key is never trusted.** Trust comes only from the local trust store, or from `--pubkey` on the command line.
5. **Phone:** `SignContext.identity.phone` is `None` unless `--include-phone` is given. Handlers cannot leak a value they never receive.
6. **No owner PII in the source tree.** The owner's values appear only in `docs/` (example config). A test enforces this (§7.5).
7. **Inputs are never modified** unless `--in-place` is given. Output is written as temp file → `fsync` → `os.replace`.

---

## 1. Project layout and setup

### 1.1 Tree

```
pyproject.toml
uv.lock
LICENSE                         # MIT
README.md
.gitignore                      # includes *.key, keys/, .sign-artifacts/ (NFR-3)
docs/config.example.toml        # the intent's values live ONLY here (and in docs/)
src/sign_artifacts/
  __init__.py                   # __version__; re-exports the public API from api.py
  __main__.py                   # `python -m sign_artifacts` → cli.main()
  api.py                        # sign_file / sign_bytes / verify_file / verify_bytes / inspect_file
  cli.py                        # click commands; argument parsing and output only, no logic
  errors.py                     # exception hierarchy (§2.7)
  paths.py                      # config dir resolution
  config.py                     # Config dataclasses, load/save TOML, schema validation
  notice.py                     # Identity, RenderedNotice, templates, license phrases
  keys.py                       # KeyStore, KeyRecord, key_id/fingerprint, passphrase resolution
  trust.py                      # TrustStore, TrustedKey, keys.json import/export
  signer.py                     # Signer protocol + Ed25519FileSigner
  statement.py                  # Statement dataclass, canonical bytes, strict parse, token codec
  armor.py                      # render/parse the text armor block (text footer + .sig sidecar)
  pipeline.py                   # sign orchestration (§0.1), self-verify, atomic write
  verify.py                     # Status, Reason, VerifyResult, verify algorithm (§4)
  inspect.py                    # InspectReport
  signlog.py                    # append-only signing log (FR-17, stretch)
  fonts/DejaVuSans.ttf          # bundled watermark font (NFR-9); fonts/LICENSE-DejaVu.txt next to it
  xmp.py                        # build_xmp_packet(ctx) -> bytes
  exif.py                       # sanitize_exif(...) -> bytes  (GPS/serial stripping)
  formats/
    __init__.py                 # Registry: detect(), get(format_id)
    base.py                     # FormatHandler protocol, SignContext, Extracted, SignOptions
    text.py                     # text/markdown/code handler
    comment_styles.py           # extension → CommentStyle table
    image_common.py             # decode, watermark draw, re-encode
    png.py                      # PNG chunk parse/serialize + handler
    jpeg.py                     # JPEG segment parse/serialize + handler
    webp.py                     # WebP handler (signature in sidecar)
    pdf.py                      # PDF handler (pikepdf)
    pdf_stamp.py                # footer content stream + rotation matrices
    pdf_incremental.py          # writer + strict validator for our incremental update
    _helvetica_widths.py        # WinAnsi glyph widths from the Adobe Core14 AFM (generated table)
    sidecar.py                  # detached .sig handling (canon detached/v1)
tests/                          # see §7
```

### 1.2 `pyproject.toml` (essentials)

```toml
[project]
name = "sign-artifacts"
version = "0.1.0"
requires-python = ">=3.11"          # pikepdf 10.x requires 3.11
license = "MIT"
dependencies = [
  "cryptography>=44,<52",           # Ed25519, OpenSSH key format   (Apache-2.0 / BSD)
  "bcrypt>=4.1",                    # encrypted OpenSSH private keys (Apache-2.0)
  "Pillow>=11.0,<14",               # images                         (MIT-CMU)
  "pikepdf>=9.0,<11",               # PDF (bundles qpdf)             (MPL-2.0, qpdf Apache-2.0)
  "click>=8.1,<9",                  # CLI                            (BSD-3)
  "tomli-w>=1.0,<2",                # write config.toml              (MIT)
]
[project.optional-dependencies]
keyring = ["keyring>=25"]           # OS keychain passphrase source  (MIT)

[project.scripts]
sign-artifacts = "sign_artifacts.cli:main"

[dependency-groups]
dev = ["pytest>=8", "pytest-cov>=5", "hypothesis>=6", "ruff>=0.6", "mypy>=1.11",
       "pypdf>=5"]                  # pypdf: independent PDF parser, used only as a test oracle

[build-system]
requires = ["hatchling>=1.25"]
build-backend = "hatchling.build"

[tool.ruff]       # line-length 100, select E,F,I,B,UP,S,RUF
[tool.mypy]       # strict = true for src/
[tool.pytest.ini_options]   # markers: oracle (needs exiftool), slow (benchmarks)
```

- Setup: `uv sync`, then `uv run sign-artifacts --help` (NFR-1).
- **No `sa` alias [AD-1].** `sa` is already the process-accounting command `sa(8)` on Linux (acct) and macOS. Users who want a short name can add a shell alias. If an alias is required, use `sigart`.
- **No PyExifTool or pyexiv2 [AD-2].** exiv2 is GPL-2.0+ and pyexiv2 is GPL-3.0, which violates D-9. IPTC-IIM writing is deferred to v0.2 as our own small APP13 writer.
- **No pypdf at runtime [AD-3].** See §3.5 and §10.
- Package data: hatch includes `src/sign_artifacts/fonts/*`. The font is loaded with `importlib.resources.files("sign_artifacts") / "fonts" / "DejaVuSans.ttf"`. DejaVu uses the Bitstream Vera license, which is permissive and MIT-compatible; this is recorded in the README license table (NFR-2).

---

## 2. Core abstractions

### 2.1 Paths and config

```python
# paths.py
def config_dir() -> Path:
    # Resolution order:
    #   1. $SIGN_ARTIFACTS_HOME
    #   2. Windows: %APPDATA%\sign-artifacts
    #   3. $XDG_CONFIG_HOME/sign-artifacts
    #   4. ~/.config/sign-artifacts
    # Created with mode 0700 on POSIX.
# Layout under config_dir():
#   config.toml
#   trusted_keys.json
#   keys/<hex16>.key      OpenSSH private key, encrypted, mode 0600
#   keys/<hex16>.pub      "ssh-ed25519 AAAA... Name <email>"
#   keys/state.json       own keys: {key_id: {valid_from, valid_to, revoked, revoked_at, reason}}
#   signing-log.jsonl     append-only signing log (FR-17)
```

`config.toml` (schema 1). **None of these values has a default in code.** `init` writes the file. The `[identity]` values below are the docs-only example:

```toml
schema = 1

[identity]
name  = "Yehuda Korotkin"          # required
email = "it.is.yehuda@gmail.com"   # required, always embedded (D-1)
phone = "053-813-8891"             # optional; embedded ONLY with --include-phone
url   = ""                         # optional rights/contact page → xmpRights:WebStatement, CiUrlWork

[notice]
year = "auto"                      # "auto" = UTC year of signing | "2026" | "2024-2026" (rendered "2024–2026", en dash)
license = "all-rights-reserved"    # DEFAULT (D-13) | CC-BY-4.0 | CC-BY-SA-4.0 | CC-BY-ND-4.0 | CC-BY-NC-4.0 | CC-BY-NC-SA-4.0 | CC-BY-NC-ND-4.0 | custom
license_text = ""                  # required when license = "custom"
verify_url = ""                    # optional (D-12); empty → the extended notice has NO verify sentence
tdm_reservation = false            # optional AI/TDM reservation (D-13), OFF by default → XMP plus:DataMining
template = "© {year} {name}. {license_phrase}"
image_template = "© {year} {name}"

[image]
watermark = "corner"               # corner | tiled | none   (tiled = corner mark + diagonal repeat, FR-6)
position = "bottom-right"          # bottom-right | bottom-left | top-right | top-left
opacity = 0.6                      # 0..1, corner mark
tiled_opacity = 0.2                # 0..1, tiled layer
scale = 0.035                      # font px = scale * min(w, h)
font_path = ""                     # optional TTF/OTF; default: bundled DejaVuSans.ttf
jpeg_quality = 95
strip_gps = true                   # legal §5 default
strip_device_ids = true

[pdf]
footer = true
font_size = 7.0                    # pt; shrinks down to 4.0 to fit

[keys]
active = ""                        # key_id; set by keygen
```

```python
# config.py
@dataclass(frozen=True)
class IdentityConfig: name: str; email: str; phone: str | None; url: str | None
@dataclass(frozen=True)
class NoticeConfig: year: str; license: str; license_text: str; verify_url: str | None
                    tdm_reservation: bool; template: str; image_template: str
@dataclass(frozen=True)
class ImageConfig: watermark: Literal["corner","tiled","none"]; position: str; opacity: float
                   tiled_opacity: float; scale: float
                   font_path: str | None; jpeg_quality: int; strip_gps: bool; strip_device_ids: bool
@dataclass(frozen=True)
class PdfConfig: footer: bool; font_size: float
@dataclass(frozen=True)
class Config: identity: IdentityConfig; notice: NoticeConfig; image: ImageConfig; pdf: PdfConfig; active_key: str | None

def load_config(path: Path | None = None) -> Config      # raises ConfigError (missing file → "run `sign-artifacts init`")
def save_config(cfg: Config, path: Path | None = None) -> None
def set_value(dotted_key: str, value: str, path: Path | None = None) -> None   # `config set notice.license CC-BY-4.0`
```

Validation rules:
- `email` must match `^[^@\s]+@[^@\s]+$`.
- `name` must be non-empty with no control characters.
- `template` may use only `{year} {name} {email} {license_phrase}`.
- `year` must match `^(auto|\d{4}|\d{4}[-–]\d{4})$`, with the first year ≤ the second.
- `verify_url` and `url`, if set, must start with `https://` or `http://`.
- `{phone}` is **rejected** in every template. Phone placement is fixed by code (§3) so it can never appear without the flag.

### 2.2 Notice rendering

```python
# notice.py
@dataclass(frozen=True)
class Identity: name: str; email: str; phone: str | None; url: str | None   # phone None unless --include-phone

@dataclass(frozen=True)
class RenderedNotice:
    year: str
    notice: str            # "© 2026 Yehuda Korotkin. All rights reserved."
    image_text: str        # "© 2026 Yehuda Korotkin"
    license_id: str
    license_phrase: str    # "All rights reserved." | "Licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)."
    license_url: str | None
    contact: str           # "it.is.yehuda@gmail.com" or "it.is.yehuda@gmail.com | 053-813-8891"
    extended: str          # long statement, see below (FR-3)
    tdm_reserved: bool
    verify_url: str | None

def render_notice(cfg: Config, identity: Identity, created: datetime,
                  license_override: str | None, tdm_override: bool | None) -> RenderedNotice
LICENSES: dict[str, tuple[str, str | None]]   # id → (phrase, url); CC 4.0 table + all-rights-reserved
```

Every part of the notice is English (D-3). The year is rendered as `2026`, or as `2024–2026` with U+2013 for a range.

`license_phrase`:
- `all-rights-reserved` → `All rights reserved.`
- a CC id → `Licensed under CC BY-NC-ND 4.0 (https://creativecommons.org/licenses/by-nc-nd/4.0/).`
- `custom` → `license_text`

`extended` is built by concatenating the following sentences, separated by single spaces (legal §6):
1. `notice`
2. only for `all-rights-reserved`: `No part of this work may be reproduced, distributed, modified or used to create derivative works without prior written permission of the author.`
3. only if `tdm_reserved`: `Text and data mining and AI training are not permitted.`
4. only if `verify_url` is non-empty: `Authenticity can be verified with the author's public key: {verify_url}.`

Golden tests cover:
- the default
- with `verify_url`
- with TDM
- with a CC license
- with a year range

### 2.3 Keys

- Algorithm: Ed25519 via `cryptography`.
- Private key format: OpenSSH, encrypted with `BestAvailableEncryption` (bcrypt KDF).

```python
# keys.py
def key_id_for(raw_pub: bytes) -> str          # "ed25519:" + sha256(raw32).hexdigest()[:16]
def ssh_fingerprint(raw_pub: bytes) -> str     # "SHA256:" + b64(sha256(ssh_wire_blob)) without padding (= ssh-keygen -lf)

@dataclass(frozen=True)
class KeyRecord:
    key_id: str; public_raw: bytes; valid_from: datetime
    valid_to: datetime | None; revoked: bool; revoked_at: datetime | None; reason: str | None
    def openssh_public(self, comment: str) -> str

class KeyStore:
    def __init__(self, root: Path) -> None
    def generate(self, *, passphrase: bytes | None, comment: str, now: datetime) -> KeyRecord   # writes .key (0600) + .pub, updates state.json
    def rotate(self, *, passphrase: bytes | None, comment: str, now: datetime) -> tuple[KeyRecord, KeyRecord]  # (old retired with valid_to=now, new)
    def revoke(self, key_id: str, *, reason: str, now: datetime) -> KeyRecord
    def list(self) -> list[KeyRecord]
    def get(self, key_id: str) -> KeyRecord
    def load_signer(self, key_id: str, passphrase_source: PassphraseSource) -> Signer   # refuses retired/revoked keys
    def import_private(self, path: Path, passphrase_source: PassphraseSource) -> KeyRecord   # e.g. ~/.ssh/id_ed25519 (Ed25519 only)

class PassphraseSource:
    # Tries, in order:
    #   1. --passphrase-file (first line, \n stripped)
    #   2. $SIGN_ARTIFACTS_PASSPHRASE
    #   3. keyring.get_password("sign-artifacts", key_id) if the extra is installed
    #   4. getpass(), only if stdin is a TTY
    # If none of these yields a passphrase → PassphraseError.
    def __init__(self, passphrase_file: Path | None = None, allow_prompt: bool = True) -> None
    def get(self, key_id: str) -> bytes | None
```

```python
# signer.py — extension point for future PKCS#11 / ed25519-sk hardware keys
class Signer(Protocol):
    @property
    def key_id(self) -> str: ...
    @property
    def public_raw(self) -> bytes: ...
    def sign(self, message: bytes) -> bytes: ...      # 64-byte Ed25519 signature
class Ed25519FileSigner:                              # wraps Ed25519PrivateKey; __repr__ must not show key material
```

On POSIX, `load_signer` refuses a `.key` file whose mode is not `0600` (or stricter), or that the current user does not own, with the same message style as ssh: `KeyPermissionError`. Windows skips this check.

### 2.4 Trust store

`trusted_keys.json` uses the same schema as the published `keys.json`. Export and import are therefore the identity transform.

```json
{"v":1,"type":"sign-artifacts/keys",
 "owner":{"name":"Yehuda Korotkin","email":"it.is.yehuda@gmail.com"},
 "keys":[{"key_id":"ed25519:3f9a1c0be2d47a91","alg":"ed25519",
          "pubkey":"ssh-ed25519 AAAAC3Nza... Yehuda Korotkin <it.is.yehuda@gmail.com>",
          "valid_from":"2026-11-03T10:00:00Z","valid_to":null,
          "revoked":false,"revoked_at":null,"reason":null}]}
```

```python
# trust.py
@dataclass(frozen=True)
class TrustedKey: key_id: str; public_raw: bytes; name: str | None; email: str | None
                  valid_from: datetime | None; valid_to: datetime | None; revoked: bool
class TrustStore:
    @classmethod
    def load(cls, path: Path | None = None) -> "TrustStore"            # default config_dir()/trusted_keys.json; missing → empty
    @classmethod
    def from_pubkeys(cls, items: Iterable[str | Path]) -> "TrustStore"  # --pubkey: ssh-ed25519 line, .pub file, or keys.json file
    def get(self, key_id: str) -> TrustedKey | None
    def add(self, key: TrustedKey) -> None; def remove(self, key_id: str) -> None; def save(self) -> None
```

- Importing a key recomputes `key_id` from the raw key. If the file's `key_id` disagrees, the import is rejected.
- `keygen`, `rotate` and `revoke` update `trusted_keys.json`, so the owner trusts their own keys automatically.
- Rotation (D-10): a retired key keeps verifying files with `created <= valid_to`.
- Revocation means compromise: every signature by that key reports INVALID, because a stolen key can backdate `created`.

### 2.5 Statement (what is signed)

Statement schema v1. Required keys are marked R; optional keys are omitted when empty (never `null`).

| key | type | R | value |
|---|---|---|---|
| `v` | int | R | `1` |
| `type` | str | R | `"sign-artifacts/statement"` |
| `alg` | str | R | `"ed25519"` |
| `key_id` | str | R | `"ed25519:<16 hex>"` |
| `pubkey` | str | R | base64url(raw 32 bytes), no padding. **Informational only.** Must hash to `key_id`. |
| `signer` | obj | R | `{"name": str, "email": str, "phone"?: str, "url"?: str}`. `phone` only if `--include-phone`. |
| `notice` | str | R | rendered notice |
| `license` | str | R | license id |
| `license_url` | str |  | |
| `tdm_reserved` | bool |  | `true` only when the TDM reservation is on; omitted otherwise |
| `created` | str | R | UTC `YYYY-MM-DDTHH:MM:SSZ` (self-asserted) |
| `format` | str | R | `text` \| `png` \| `jpeg` \| `webp` \| `pdf` \| `binary` |
| `canon` | str | R | `text/v1` \| `png-chunk/v1` \| `jpeg-app11/v1` \| `pdf-incremental/v1` \| `detached/v1` |
| `hash_alg` | str | R | `"sha256"` |
| `content_hash` | str | R | lowercase hex sha256 of the signed content |
| `content_length` | int | R | byte length of the signed content (for PDF this is `signed_length`) |
| `filename` | str | R | basename at signing time. Informational, never checked. |
| `tool` | str | R | `"sign-artifacts/0.1.0"` |
| `ext` | obj |  | reserved extension map (e.g. `pixels_sha256` in v0.2). v0.1 verifiers ignore its contents. |

```python
# statement.py
DOMAIN = b"sign-artifacts/v1\x00"
TOKEN_PREFIX = "sa1."
MAX_STATEMENT = 16 * 1024

@dataclass(frozen=True)
class Statement:
    ...  # fields as above
    def to_bytes(self) -> bytes:
        # json.dumps(d, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()
        # No floats anywhere.
        ...
    @classmethod
    def parse(cls, raw: bytes) -> "Statement":
        # Strict UTF-8 JSON. object_pairs_hook rejects duplicate keys.
        # Allowed JSON types: str, int, bool, object (no floats, no null).
        # Rejects unknown top-level keys (except inside "ext"), wrong types, v != 1,
        # alg/hash_alg mismatch, and malformed created/key_id/content_hash.
        # Raises MalformedSignature.
        ...

def signing_input(statement_bytes: bytes) -> bytes:  # DOMAIN + statement_bytes
def encode_token(statement_bytes: bytes, sig: bytes) -> str:
    # "sa1." + b64url(statement) + "." + b64url(sig), no padding. ASCII only.
def decode_token(token: str) -> tuple[bytes, bytes]:
    # Strict. Accepts and IGNORES an optional 4th "." segment (reserved: unsigned
    # evidence such as TSA tokens). sig must be 64 bytes. Raises MalformedSignature.
```

Verification always checks the signature over the **stored** statement bytes. It never re-serializes them.

### 2.6 Format handler interface and registry

```python
# formats/base.py
@dataclass(frozen=True)
class SignOptions:
    include_phone: bool = False; license: str | None = None; tdm: bool | None = None   # None = use config
    watermark: Literal["corner","tiled","none"] | None = None   # None = use config; "none" = --no-watermark
    keep_exif: bool = False             # True = do not strip GPS/device ids
    detached: bool = False              # notice + metadata, but the signature goes to <out>.sig
    sidecar_only: bool = False          # no modification at all; sign bytes as-is into <out>.sig
    resign: bool = False                # set AUTOMATICALLY by the pipeline when the input already has a container (FR-15):
                                        # strip it and DO NOT re-apply the visible notice
    log: bool = True                    # append to the signing log (FR-17); --no-log
    jpeg_quality: int | None = None

@dataclass
class SignContext:
    identity: Identity                  # phone already None unless include_phone
    notice: RenderedNotice
    key_id: str
    created: datetime
    options: SignOptions
    image: ImageConfig; pdf: PdfConfig
    source_name: str
    warnings: list[str]                 # handlers append; CLI prints to stderr

@dataclass(frozen=True)
class Extracted:
    token: str
    span: tuple[int, int] | None        # byte span of the container in the file (None for PDF)
    armor_fields: dict[str, str]        # text only: human-readable lines, checked against the statement

class FormatHandler(Protocol):
    format_id: ClassVar[str]            # "text" | "png" | "jpeg" | "webp" | "pdf"
    canon_id: ClassVar[str]
    extensions: ClassVar[frozenset[str]]
    embeds_signature: ClassVar[bool]    # False → signature always goes to the sidecar (webp)

    def detect(self, data: bytes, path: Path) -> bool
    def check_supported(self, data: bytes) -> None          # raise UnsupportedInput (encrypted PDF, APNG, CMYK...)
    def apply_notice(self, data: bytes, ctx: SignContext) -> bytes
    def apply_metadata(self, data: bytes, ctx: SignContext) -> bytes
    def signed_content(self, data: bytes, ext: Extracted | None, st: Statement | None) -> bytes
        # The exact bytes to hash (canonicalized, container removed).
        # Called with ext=None at sign time (on B), and with ext/st at verify time (on B').
        # May raise TamperError(reason).
    def embed_signature(self, data: bytes, token: str, ctx: SignContext) -> bytes
    def extract_signature(self, data: bytes) -> Extracted | None
        # None = no container. Raises MalformedSignature or MultipleSignatures.
    def strip_signature(self, data: bytes) -> bytes          # used when re-signing (FR-15)
    def read_metadata(self, data: bytes) -> dict[str, object]   # for inspect

# formats/__init__.py
class Registry:
    def register(self, h: FormatHandler) -> None
    def detect(self, data: bytes, path: Path) -> FormatHandler | None
        # Magic bytes first (PNG/JPEG/WebP/PDF); then text (extension in a known text set
        # AND strict UTF-8 AND no NUL). If the magic disagrees with the extension → warn
        # and use the magic.
    def get(self, format_id: str) -> FormatHandler
REGISTRY: Registry   # pre-populated with text, png, jpeg, webp, pdf
```

Future handlers plug into this registry: C2PA, PAdES, WebP-embedded, TIFF. A `PostProcessor` hook in `pipeline.py` runs *after* `embed_signature` and is reserved for PAdES, which must be applied last. A `TimestampProvider` hook stamps the token's 4th segment. Both are no-ops in v0.1.

### 2.7 Errors

`SignArtifactsError` is the base. Subclasses:
- `ConfigError`
- `KeyStoreError`
- `KeyPermissionError`
- `PassphraseError`
- `UnsupportedInput`
- `MalformedSignature`
- `MultipleSignatures`
- `TamperError(reason)`
- `SelfVerifyError` (an internal bug; output is not written)

---

## 3. Per-format specification

Common definitions:
- `H(x) = sha256(x)`.
- "Token" is the string from §2.5.
- Default output is `<stem>.signed<ext>` in the input's directory.

### 3.1 Text, Markdown and code (`format=text`, `canon=text/v1`)

**Accepted:**
- `.txt .text .md .markdown`
- code (D-6 stretch, milestone M9): the table below
- `.json` and `.ipynb` cannot hold comments. They are signed **sidecar-only automatically**, with the warning "notice not embedded" (A-4).

The input must be strict UTF-8 with no NUL bytes. A file with a text extension that fails this check is also signed sidecar-only automatically, with a warning (A-4).

**Comment styles** (`comment_styles.py`). `p` is the line prefix. `open`/`close` are wrapper lines (empty means none). Header modes:
- `plain`: lines written with prefix `p`
- `visible`: one plain paragraph
- `wrapped`: header placed inside `open`/`close`

| style | extensions | header mode | `p` | `open` / `close` |
|---|---|---|---|---|
| none | .txt .text | plain | `""` | — |
| markdown | .md .markdown | visible (no prefix); footer wrapped | `""` | `<!--` / `-->` |
| hash | .py .sh .bash .zsh .rb .pl .r .yaml .yml .toml | plain | `"# "` | — |
| slash | .js .mjs .cjs .ts .tsx .jsx .java .c .h .cc .cpp .hpp .cs .go .rs .swift .kt .kts .scala | plain | `"// "` | — |
| dashdash | .sql .lua .hs | plain | `"-- "` | — |
| css | .css .scss .less | wrapped | `""` | `/*` / `*/` |
| markup | .html .htm .xml .svg | wrapped | `""` | `<!--` / `-->` |

**Insertion point** for the header, applied in order on the decoded text with the BOM removed:
1. Skip a `#!` shebang line (line 1).
2. Skip a PEP 263 coding line (line 1 or 2) matching `^[ \t\f]*#.*?coding[:=]`.
3. Skip `<?xml …?>` if it starts the file.
4. For Markdown, skip a front-matter block: line 1 is `---` or `+++`, up to and including the matching closing line.

**EOL:** let `E` be the dominant line ending of the input (`\r\n` if its count is ≥ that of bare `\n`, else `\n`). All inserted lines end with `E`. A BOM is preserved as-is.

**Header** (part of the signed content). For `plain` style, each line is prefixed with `p`:
```
{extended notice, word-wrapped at 78 - len(p) columns (textwrap, break_long_words=False)}
Contact: {contact}
Signed with sign-artifacts (key {key_id}); signature block at end of file.
<empty line>
```
- `visible` (Markdown): the extended notice and the two other lines, unwrapped, joined with a single space into one paragraph, followed by an empty line. The email renders as an autolink: `Contact: <email>`.
- `wrapped`: `open`, the lines, `close`, then an empty line.
- When re-signing (FR-15) the header is **not** re-inserted. The existing header stays as content.

**Body rule:** if the body does not end with an EOL, append `E`. Nothing else in the original changes (FR-5).

**Footer** (the container, excluded from the hash). It is appended after one empty line (`E`). Each line is `p` + text, and the block is wrapped in `open`/`close` when the style has them:
```
-----BEGIN SIGN-ARTIFACTS SIGNATURE-----
Version: 1
Signer: {name} <{email}>
Key-Id: {key_id}
Created: {created}
Statement:
 {b64url statement, 64-char chunks, one per line, each line prefixed with one space}
Signature: {b64url sig}
-----END SIGN-ARTIFACTS SIGNATURE-----
```
The file ends with `E` after the last line. `armor.py` renders and parses this block. `Version`, `Signer`, `Key-Id` and `Created` are copies. Verify checks them against the statement (`HEADER_MISMATCH`).

**Canonicalization `text/v1`:** `canon(data: bytes) -> bytes`
1. Strict UTF-8 decode; on failure → `MalformedSignature`/`UnsupportedInput`.
2. Remove one leading U+FEFF.
3. Replace `\r\n` with `\n`, then `\r` with `\n`.
4. Locate the container: the **last** line equal to `p + "-----BEGIN SIGN-ARTIFACTS SIGNATURE-----"`, optionally preceded by a line equal to `open`. It must be followed by an END line, optionally followed by `close`, and after that only `[ \t\n]*` may remain. If found, cut the text at the start of the container (the `open` line if present, else the BEGIN line).
   - More than one well-formed container → `MultipleSignatures`.
   - A BEGIN line with no valid END → `MalformedSignature`.
5. `text = text.rstrip("\n") + "\n"`. If `text` is now only `"\n"`, it becomes `""`.
6. Return `text.encode("utf-8")`.

The following are not applied: NFC, tab expansion, per-line whitespace stripping.

**Invariant (unit-test):** `canon(B) == canon(B + E + footer)`, and canon is unchanged by CRLF↔LF conversion and by BOM add/remove.

### 3.2 PNG (`format=png`, `canon=png-chunk/v1`)

**Chunk codec** (`png.py`, stdlib only):
```python
SIG = b"\x89PNG\r\n\x1a\n"
@dataclass(frozen=True)
class Chunk:
    type: bytes; data: bytes; offset: int; length_total: int
def parse_chunks(data: bytes) -> list[Chunk]
    # Verifies SIG, every CRC (zlib.crc32(type+data)), IHDR first, exactly one IEND.
def make_chunk(type_: bytes, data: bytes) -> bytes   # >I len | type | data | >I crc
def make_itxt(keyword: str, text: str) -> bytes
    # data = keyword.latin1 + b"\0" + b"\0\0" (uncompressed, method 0) + b"\0" (lang "") + b"\0" (translated "") + text.utf8
```
`check_supported` rejects:
- APNG (an `acTL` chunk is present)
- images Pillow cannot open

**apply_notice:** see §3.6 (decode → watermark → re-encode losslessly).
- Pillow is called with `icc_profile=` and `dpi=` from the source.
- **No** `exif=` or `pnginfo=`. Metadata is added in the next step.
- Mode: RGB and RGBA are kept. L, LA and P are converted to RGBA. 16-bit images are converted to RGBA with a warning.
- Skipped if the watermark is `none` or when re-signing.

**apply_metadata** (byte level, no re-encode):
1. Remove every `tEXt`, `zTXt`, `iTXt` and `eXIf` chunk. Source text chunks may contain PII or tool paths.
2. Immediately before the first `IDAT`, insert in this order:
   - `eXIf` = `sanitize_exif(source_exif, ctx)` without the 6-byte `Exif\0\0` prefix (§3.7)
   - `iTXt("Author", name)`
   - `iTXt("Copyright", notice)`
   - `iTXt("Disclaimer", extended)`
   - `iTXt("XML:com.adobe.xmp", xmp_packet)`

**embed_signature:** insert `make_itxt("sign-artifacts", token)` immediately before the `IEND` chunk.

**extract_signature:**
- Collect the `iTXt` chunks whose keyword is `sign-artifacts`.
- 0 → `None`; more than 1 → `MultipleSignatures`.
- Compression flag ≠ 0 → `MalformedSignature`.
- Otherwise return the span of that chunk.

**signed_content** = `data[:start] + data[end:]` (a byte splice; nothing is re-serialized). At sign time it is `data` itself.

### 3.3 JPEG (`format=jpeg`, `canon=jpeg-app11/v1`)

**Segment codec** (`jpeg.py`, stdlib only):
```python
@dataclass(frozen=True)
class Segment:
    marker: int; offset: int; length_total: int; payload: bytes   # length_total includes FF xx and the length bytes
def parse_header_segments(data: bytes) -> tuple[list[Segment], int]
    # Starts at SOI (FFD8). Skips FF fill bytes. Markers 0x01 and D0–D7 have no length.
    # Stops at SOS (FFDA) and returns (segments, sos_offset).
    # Everything from SOS to end of file is opaque and never modified.
def make_segment(marker: int, payload: bytes) -> bytes
    # FF marker + >H (len(payload)+2) + payload. len(payload) <= 65533, else UnsupportedInput.
EXIF_ID = b"Exif\x00\x00"
XMP_ID = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_ID = b"http://ns.adobe.com/xmp/extension/\x00"
PS_ID = b"Photoshop 3.0\x00"
SA_ID = b"sign-artifacts\x00"
```
`check_supported` rejects:
- CMYK/YCCK images (Pillow mode `CMYK`) [AD-4]
- files that fail to parse

**apply_notice:** see §3.6.
- `save(format="JPEG", quality=cfg.jpeg_quality (95), subsampling=0, optimize=True, icc_profile=src_icc, dpi=src_dpi)`. Again no `exif=`.
- This is a lossy re-encode, which is documented. It is skipped when the watermark is `none` or when re-signing, so a JPEG is re-encoded **only** when a watermark is drawn.

**apply_metadata** (byte level):
1. Remove these segments before SOS:
   - APP1 starting with `EXIF_ID`, `XMP_ID` or `XMP_EXT_ID`
   - APP13 starting with `PS_ID` (IPTC; v0.2 rewrites it)
   - any existing APP11 starting with `SA_ID`
2. Keep APP0 (JFIF), APP2 (ICC), APP14 (Adobe) and all other segments.
3. Insert, right after APP0 if present (otherwise after SOI):
   - `make_segment(0xE1, EXIF_ID + tiff)` where `tiff` comes from `sanitize_exif`
   - `make_segment(0xE1, XMP_ID + xmp_packet)`, where the packet must be ≤ 65502 bytes

**embed_signature:** insert `make_segment(0xEB, SA_ID + token.ascii)` immediately after the XMP APP1 segment.

**extract_signature:**
- Among the pre-SOS segments, take the APP11 segments whose payload starts with `SA_ID`.
- 0 → `None`; more than 1 → `MultipleSignatures`.
- The span is the full segment, including `FF EB` and the length.

**signed_content** = the byte splice, as for PNG.

### 3.4 WebP (`format=webp`, canon of the signature = `detached/v1`) [AD-5]

WebP is supported **with notice + metadata embedded and the signature always in a sidecar**.
- Embedding our own RIFF chunk needs VP8X flag handling and RIFF size fixups. That is planned for v0.2 as canon `webp-chunk/v1`.
- `check_supported` rejects animated WebP (`n_frames > 1`).

apply_notice + apply_metadata are done in a **single** Pillow save:
- lossless if the source contains a `VP8L` chunk, else `quality=95`
- `icc_profile=`
- `exif=sanitize_exif(...)` with the `Exif\0\0` prefix stripped, as Pillow expects for WebP
- `xmp=xmp_packet` ⚠ **unverified kwarg**, see §10. If it is unsupported, skip XMP and warn.

`embeds_signature = False`, so the pipeline writes `<out>.webp.sig` (§3.8).

### 3.5 PDF (`format=pdf`, `canon=pdf-incremental/v1`)

**check_supported** rejects:
- encrypted files (`pdf.is_encrypted`)
- files with existing digital signatures: Root `/Perms`, an `/AcroForm` with `/SigFlags` bit 1, or any field with `/FT /Sig`. Message: "would break existing signatures; use --sidecar-only" (FR-10, see AD-12).

If the XMP declares `pdfaid:part`, the tool warns: "output will no longer be PDF/A conformant".

**apply_notice** (pikepdf, `pdf_stamp.py`), skipped if `pdf.footer=false` or when re-signing.

Text, encoded as cp1252/WinAnsi:
```
footer = f"{notice} Contact: {contact}. Verify: sign-artifacts, key {key_id}."
```
- If it is not encodable in cp1252, raise `UnsupportedInput("PDF footer needs Latin-1 text in v0.1")`. Unicode/Hebrew footers need an embedded TTF (v0.2).
- `©` (0xA9), `·` (0xB7) and `–` (0x96) are valid.

Font: one indirect object per document:
```
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>
```

Per page:
1. `box = page.CropBox or MediaBox` (after resolving inheritance), giving `(llx, lly, urx, ury)`, `w = urx-llx`, `h = ury-lly`.
2. `R = (/Rotate inherited or 0) mod 360`. The visual width is `W = w` for R ∈ {0, 180} and `W = h` for R ∈ {90, 270}.
3. Resources: if the page has no `/Resources` of its own, copy the nearest inherited `/Resources` dictionary from the `/Parent` chain onto the page first. Then `fname = page.add_resource(font, Name.Font, prefix="SAFoot")`.
4. Size: `size = cfg.font_size`. Measure `tw = sum(widths[b] for b in encoded) * size / 1000`. While `tw > W - 2*18` and `size > 4.0`, decrease `size` by 0.25. If it still doesn't fit, truncate with "…" (0x85).
5. `x = (W - tw) / 2`, `y = 12` (pt above the visual bottom edge).
6. Rotation matrix `cm` (maps the visual frame to user space):

| R | cm |
|---|---|
| 0 | `1 0 0 1 llx lly` |
| 90 | `0 1 -1 0 urx lly` |
| 180 | `-1 0 0 -1 urx ury` |
| 270 | `0 -1 1 0 llx ury` |

7. Content. `page.contents_add(b"q\n", prepend=True)`, then `page.contents_add(stamp)` where `stamp` is:
```
Q
q
/Artifact <</Type /Pagination /Subtype /Footer>> BDC
{cm} cm
BT
/{fname} {size:.2f} Tf
0.35 g
{x:.2f} {y:.2f} Td
({literal}) Tj
ET
EMC
Q
```
   `literal` is the cp1252 bytes with `\`, `(` and `)` backslash-escaped.

**apply_metadata** (pikepdf):
- Remove docinfo `/SignArtifactsSig` if present.
- `with pdf.open_metadata(set_pikepdf_as_editor=False, update_docinfo=True) as m:` set:
  - `dc:creator = [name]`
  - `dc:rights = notice`
  - `xmpRights:Marked = "True"`
  - `xmpRights:UsageTerms = extended`
  - `xmpRights:WebStatement = license_url or url` (only if one is set)
  - only if `tdm_reserved`: `{http://ns.useplus.org/ldf/xmp/1.0/}DataMining = "http://ns.useplus.org/ldf/vocab/DMI-PROHIBITED"`, written in Clark notation ⚠ U-9
- Then set docinfo `/Author = name` and `/Copyright = notice`, plus the custom key `/Rights = extended`.

**Save** (both steps, so `B` is in classic-xref form):
```python
pdf.save(buf, linearize=False, qdf=False, deterministic_id=True,
         object_stream_mode=pikepdf.ObjectStreamMode.disable,
         compress_streams=True)
```
Post-condition (asserted in code):
- `B` has a trailer `/ID` and an indirect `/Info`.
- `B.rstrip(b"\r\n")` ends with `b"%%EOF"`.

**embed_signature** (`pdf_incremental.py`, stdlib + pikepdf for reading `B` only):
```python
def append_signature(B: bytes, token: str) -> bytes
```
1. Open `B` with pikepdf to read:
   - `(N, G) = trailer.Info.objgen`
   - `size = trailer.Size`
   - `root_ref = "%d %d R" % Root.objgen`
   - `id_bytes = trailer.ID`
2. Let `prev` be the integer after the last `startxref` in `B`.
3. Build the Info dictionary: `info = pikepdf.Dictionary(trailer.Info)` (a shallow copy), set `info.SignArtifactsSig = pikepdf.String(token)`, and `body = info.unparse()` ⚠ see §10.
4. Let `ofs = len(B)`. Write the tail as exact bytes, with LF line endings except the xref entry line, which ends `\r\n` (20-byte entries). The second line below is `body`:
```
{N} {G} obj
<< …existing Info entries… /SignArtifactsSig (sa1.…) >>
endobj
xref
{N} 1
{ofs:010d} {G:05d} n\r
trailer
<< /Size {size} /Root {root_ref} /Info {N} {G} R /Prev {prev} /ID [<{hex0}> <{hex1}>] >>
startxref
{xref_ofs}
%%EOF
```
5. `content_length = signed_length = len(B)` and `content_hash = H(B)` are in the statement. This works because the statement is built before the tail; the tail only carries the token.

**extract_signature:**
- Open `B'` with pikepdf and read docinfo `/SignArtifactsSig`.
- Absent → `None`; not a string → `MalformedSignature`.
- Multiple containers cannot occur by construction. A second appended update is caught by the tail check.

**signed_content** (verify, `validate_tail(Bp, st) -> bytes`): every failure raises `TamperError(MODIFIED_AFTER_SIGNING)`.
1. `L = st.content_length`; require `0 < L < len(Bp)` and `Bp[:L].rstrip(b"\r\n").endswith(b"%%EOF")`.
2. `tail = Bp[L:]` must fully match (DOTALL, anchored):
```
\A(\d+) (\d+) obj\n(<<.*>>)\nendobj\nxref\n\1 1\n(\d{10}) (\d{5}) n\r\ntrailer\n(<<.*?>>)\nstartxref\n(\d+)\n%%EOF\r?\n?\Z
```
   with these checks:
   - entry offset == `L`
   - entry generation == group 2
   - `startxref` value == `L + tail.index(b"xref\n")`
3. Open `Bp[:L]` and `Bp` with pikepdf and require:
   - same `Root.objgen`
   - `Bp.trailer.Info.objgen == (N, G)`, and that object is in `Bp[:L]`
   - `Bp`'s trailer keys ⊆ {Size, Root, Info, Prev, ID}, with no `/Encrypt`
   - for every key k ≠ `/SignArtifactsSig`: `Bp.docinfo[k].unparse(resolved=True) == B.docinfo[k].unparse(resolved=True)`, and the key sets are equal
4. Return `Bp[:L]`.

**strip_signature** (re-sign, FR-15): if `validate_tail` succeeds, return `Bp[:L]`. Otherwise delete the key during `apply_metadata`, which happens anyway because of the full rewrite.

### 3.6 Image notice (watermark, `image_common.py`)

```python
def draw_watermark(im: Image.Image, text: str, cfg: ImageConfig, mode: Literal["corner","tiled"]) -> Image.Image
```
1. `im = ImageOps.exif_transpose(im)` and record `transposed=True`, so the EXIF Orientation is later written as 1.
2. `base = im.convert("RGBA")`. Draw on a transparent overlay layer of the same size.
3. Sizing:
   - `m = min(w, h)`
   - `size = max(10, round(m * cfg.scale))`
   - `margin = max(4, round(m * 0.02))`
   - `stroke = max(1, size // 15)`
4. Font: `ImageFont.truetype(cfg.font_path or BUNDLED_DEJAVU, size)` (NFR-9). Pillow wheels ship FreeType. If `PIL.features.check("freetype2")` is false, raise `UnsupportedInput` with a clear message.
5. Fit: measure with `draw.textbbox((0,0), text, font=font, stroke_width=stroke)`. While the width is greater than `w - 2*margin` and `size > 6`, reduce `size` by 1. If it still doesn't fit, raise `UnsupportedInput("image too small for notice; use --no-watermark")`.
6. Place according to `position` (default bottom-right):
   - `x = w - margin - tw - bbox_left`
   - `y = h - margin - th - bbox_top`
7. Draw:
   - `fill = (255, 255, 255, a)` and `stroke_fill = (0, 0, 0, a)`, where `a = round(opacity * 255)`
   - `Image.alpha_composite(base, overlay)`
8. **Tiled** (`mode="tiled"`, drawn first, then the corner mark from steps 3–7 on top):
   - `d = ceil(hypot(w, h))`
   - layer `T = Image.new("RGBA", (d, d), (0,0,0,0))`
   - draw `text` (same font size, no stroke, `fill=(255,255,255,round(tiled_opacity*255))`) on a grid with step `(round(tw*1.6), round(th*4))`; every other row is offset by half a step
   - `T = T.rotate(30, resample=BICUBIC)`
   - center-crop `T` to `w×h` and `alpha_composite` it onto `base`
9. Convert back: RGB sources go back to RGB. RGBA, LA and P sources stay RGBA (PNG/WebP). JPEG output is always RGB.

The image dimensions are unchanged (FR-6).

### 3.7 EXIF sanitization and XMP

```python
# exif.py
def sanitize_exif(src: Image.Exif | None, ctx: SignContext, *, transposed: bool) -> bytes
```
- Returns `b"Exif\x00\x00" + TIFF`. Callers strip the 6-byte prefix where the format needs it.
- Start from a copy of the source EXIF, or empty. Unless `--keep-exif` is given (FR-8 opt-out):
  - delete IFD0 `0x8825` (GPS pointer) and the GPS IFD itself, with a warning if it was present
  - delete IFD0 `0x013C` (HostComputer)
  - delete Exif-IFD tags:
    - `0xA430` CameraOwnerName
    - `0xA431` BodySerialNumber
    - `0xA435` LensSerialNumber
    - `0x927C` MakerNote (it holds serial numbers)
- **Always:**
  - drop IFD1 (the thumbnail), because it would hold the un-watermarked original
  - set `0x013B` Artist = `ascii_fold(name)`
  - set `0x8298` Copyright = `ascii_fold(notice)`, where `©`→`(c)`, `–`→`-` and `·`→`-`, then NFKD, then non-ASCII characters are dropped
  - set `0x0112` Orientation = 1 if `transposed`
- Full Unicode values are carried only in XMP and PNG iTXt.
- Serialize with `exif.tobytes()` ⚠ §10. A post-condition test re-parses the output and asserts that no GPS, serial or MakerNote tags remain.

```python
# xmp.py
def build_xmp_packet(ctx: SignContext) -> bytes   # UTF-8, every value XML-escaped
```
```xml
<?xpacket begin="﻿" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xmpRights="http://ns.adobe.com/xap/1.0/rights/"
    xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/"
    xmlns:Iptc4xmpCore="http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/"
    xmlns:plus="http://ns.useplus.org/ldf/xmp/1.0/"
    xmlns:sa="urn:sign-artifacts:xmp:1.0/">
   <dc:creator><rdf:Seq><rdf:li>{name}</rdf:li></rdf:Seq></dc:creator>
   <dc:rights><rdf:Alt><rdf:li xml:lang="x-default">{notice}</rdf:li></rdf:Alt></dc:rights>
   <xmpRights:Marked>True</xmpRights:Marked>
   <xmpRights:UsageTerms><rdf:Alt><rdf:li xml:lang="x-default">{extended}</rdf:li></rdf:Alt></xmpRights:UsageTerms>
   {?license_url|url}<xmpRights:WebStatement>{license_url or url}</xmpRights:WebStatement>
   {?tdm}<plus:DataMining>http://ns.useplus.org/ldf/vocab/DMI-PROHIBITED</plus:DataMining>
   <photoshop:Credit>{name}</photoshop:Credit>
   <Iptc4xmpCore:CreatorContactInfo rdf:parseType="Resource">
    <Iptc4xmpCore:CiEmailWork>{email}</Iptc4xmpCore:CiEmailWork>
    {?phone}<Iptc4xmpCore:CiTelWork>{phone}</Iptc4xmpCore:CiTelWork>
    {?url}<Iptc4xmpCore:CiUrlWork>{url}</Iptc4xmpCore:CiUrlWork>
   </Iptc4xmpCore:CreatorContactInfo>
   <sa:KeyId>{key_id}</sa:KeyId>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="r"?>
```
(`begin` holds the literal U+FEFF character.) The source XMP and IPTC are **not** carried over in v0.1, which is documented. ICC profiles are carried over.

**IPTC (D-11):** the rights fields are written through IPTC Core, which is XMP-based (`Iptc4xmpCore`, `photoshop:Credit`, `plus:`), together with `dc:` and `xmpRights:`. No legacy IPTC-IIM (JPEG APP13) is written in v0.1, and there is no pyexiv2. A hand-written IIM writer is future work (§9).

### 3.8 Sidecar `.sig` (`canon=detached/v1`)

Used in these cases:
- WebP, always
- `--detached`, for any supported format
- `--sidecar-only`, for any file, including unsupported types; no notice, `format="binary"` unless the format was detected
- automatically for `.json`/`.ipynb` and for non-UTF-8 files with a text extension (A-4)

Rules:
- `content_hash = H(entire file bytes)`, `content_length = len(file)`.
- Path: `<signed file>.sig`, or `--sig PATH` at verify time.
- Content: the §3.1 armor block with `p=""`, no wrapper, LF line endings, UTF-8.
- Canon for verification: the sidecar's statement must have `canon == "detached/v1"` and `format` must equal the detected format (or `binary`).

### 3.9 Signing log (`signlog.py`, FR-17, stretch)

- File: `config_dir()/signing-log.jsonl`, opened with `open(path, "a")` only and never rewritten, mode 0600.
- Each `sign` appends one JSON line after the output is written:
  `{"ts", "input", "output", "sidecar", "format", "canon", "content_hash", "key_id", "license", "created", "token_sha256"}`.
  Paths are absolute. There is no phone field.
- `--no-log` skips the append. Failing to append is a warning, not an error.
- Publishing the log (for example to a git repository) is left to the user.

---

## 4. Verify, inspect, results

```python
class Status(StrEnum): VALID="VALID"; INVALID="INVALID"; UNSIGNED="UNSIGNED"; UNKNOWN_KEY="UNKNOWN_KEY"
class Reason(StrEnum):
    MALFORMED="MALFORMED"; MULTIPLE_SIGNATURES="MULTIPLE_SIGNATURES"; FORMAT_MISMATCH="FORMAT_MISMATCH"
    HASH_MISMATCH="HASH_MISMATCH"; MODIFIED_AFTER_SIGNING="MODIFIED_AFTER_SIGNING"
    HEADER_MISMATCH="HEADER_MISMATCH"; BAD_SIGNATURE="BAD_SIGNATURE"
    KEY_REVOKED="KEY_REVOKED"; KEY_EXPIRED="KEY_EXPIRED"; PUBKEY_MISMATCH="PUBKEY_MISMATCH"
@dataclass(frozen=True)
class VerifyResult:
    path: Path; status: Status; reason: Reason | None; detail: str
    container: Literal["embedded","sidecar"] | None; format: str | None
    statement: Statement | None; key: TrustedKey | None
    embedded_key_consistent: bool | None     # UNKNOWN_KEY only: the sig verifies under the statement's own pubkey
    warnings: list[str]
    def to_json(self) -> dict[str, object]

def verify_bytes(data: bytes, filename: str, *, trust: TrustStore, sidecar: bytes | None = None) -> VerifyResult
def verify_file(path: Path, *, trust: TrustStore | None = None, sig_path: Path | None = None) -> VerifyResult
```

**Algorithm:**
1. `h = REGISTRY.detect(data, path)`. If it is `None`, only a sidecar is possible.
2. Embedded container: if `h.embeds_signature`, `ext = h.extract_signature(data)`.
   - `MalformedSignature` → INVALID/MALFORMED
   - `MultipleSignatures` → INVALID/MULTIPLE_SIGNATURES
3. If `ext` is `None`: use the sidecar (`sig_path`, or `<path>.sig` if it exists). Otherwise → **UNSIGNED**.
   - If both an embedded container and a sidecar exist, verify the embedded one and add a warning.
4. `stmt_bytes, sig = decode_token(token)` and `st = Statement.parse(stmt_bytes)`. Any error → INVALID/MALFORMED.
5. `st.format`/`st.canon` must equal `h.format_id`/`h.canon_id` (or `detached/v1` for a sidecar); otherwise → INVALID/FORMAT_MISMATCH.
6. `key_id_for(b64url_decode(st.pubkey)) != st.key_id` → INVALID/PUBKEY_MISMATCH.
7. `content = h.signed_content(data, ext, st)` (sidecar: `data`).
   - `TamperError` → INVALID/MODIFIED_AFTER_SIGNING
   - `len(content) != st.content_length` or `H(content).hex() != st.content_hash` → INVALID/**HASH_MISMATCH**
8. Text only: the armor fields `Version`, `Signer`, `Key-Id` and `Created` must equal the statement values; otherwise → INVALID/HEADER_MISMATCH.
9. `tk = trust.get(st.key_id)`. If it is `None` → **UNKNOWN_KEY**. Set `embedded_key_consistent` = Ed25519 verify under `st.pubkey`. The result is reported but never upgrades the status.
10. Ed25519 verify of `(tk.public_raw, signing_input(stmt_bytes), sig)` fails → INVALID/BAD_SIGNATURE.
11. Key status:
    - `tk.revoked` → INVALID/KEY_REVOKED
    - `tk.valid_to` and `st.created > tk.valid_to` → INVALID/KEY_EXPIRED
    - `st.created < tk.valid_from` → warning only
12. **VALID.** If `st.signer` differs from the trust-store `name`/`email`, add a warning.

**Human output** (FR-12, FR-13; snapshot-tested per status). The enum `UNKNOWN_KEY` is displayed as `UNTRUSTED KEY`, the PROJECT_PLAN wording. `INVALID` is displayed as `INVALID (MODIFIED)` for HASH_MISMATCH and MODIFIED_AFTER_SIGNING, and as `INVALID (<reason>)` otherwise.
```
VALID  photo.signed.png
  signer:    Yehuda Korotkin <it.is.yehuda@gmail.com>
  key:       ed25519:3f9a1c0be2d47a91  SHA256:Xb3…  (trusted: "Yehuda Korotkin", active)
  signed at: 2026-11-03T10:15:00Z (claimed by signer, not independently timestamped)
  sha256:    9c1e…  (png-chunk/v1, embedded)
  license:   All rights reserved.
  note:      Proves this file is unchanged since it was signed with this key.
             It does not prove authorship or creation date.
```
- INVALID adds: `The file was changed after signing. Any re-save, re-encode, edit or metadata stripping (e.g. by social media or messaging apps) breaks the signature. Compare with the original file.`
- UNTRUSTED KEY adds: `Signed with key <id>, which is not in your trusted keys. Get the owner's published public key and run: sign-artifacts trust add <file>` (or `--pubkey`).
- UNSIGNED adds: `No sign-artifacts signature found (embedded or <file>.sig).`

`--json` emits `VerifyResult.to_json()`, one object per file (a JSON array when there are several files). Its fields:
- `file`, `status`, `reason`, `detail`
- `container`, `canon`, `format`
- `content_hash`
- `key_id`, `fingerprint`, `key_trusted`, `key_status`
- `signer`, `created`, `license`
- `warnings`

**Exit codes** (`verify`). For several files the exit code is the most severe one, in the order 5 > 1 > 4 > 3 > 0:

| code | meaning |
|---|---|
| 0 | VALID |
| 1 | INVALID |
| 2 | usage error (click default) |
| 3 | UNSIGNED |
| 4 | UNKNOWN_KEY |
| 5 | operational error (I/O, unsupported or corrupt input, config) |

`sign`, `keygen` and the other commands use 0 for success, 2 for usage and 5 for errors.

**inspect** (no trust needed, never fails on an untrusted key): `inspect_file(path) -> InspectReport` contains:
- the detected format
- `h.read_metadata()`:
  - EXIF Artist/Copyright
  - XMP dc:creator/dc:rights/UsageTerms/contact
  - PNG text chunks
  - PDF docinfo + XMP
  - text header lines
- container presence and type (embedded/sidecar)
- the decoded statement, pretty-printed
- the token sizes
- whether `key_id` is in the local trust store

`inspect` does not hash or verify signatures. It says "run `verify` to check".

---

## 5. CLI (`click`, program `sign-artifacts`)

Global options:
- `--config PATH`
- `--home PATH` (same as `$SIGN_ARTIFACTS_HOME`)
- `-q/--quiet`
- `--json` (machine-readable stdout; warnings still go to stderr)
- `--version`

| Command | Options | Behaviour |
|---|---|---|
| `init` | `--name --email [--phone] [--url] [--verify-url] [--license ID] [--tdm/--no-tdm] [--force]` | Writes `config.toml`. Prompts for missing name/email only on a TTY. Refuses to overwrite without `--force`. Prints the next step (`keygen`). |
| `config show` / `config path` / `config set KEY VALUE` | | `show` masks the phone as `***-8891` unless `--reveal`. |
| `keygen` | `[--no-passphrase] [--force] [--passphrase-file F]` | Creates a key, prints `key_id` + SSH fingerprint, and sets `keys.active`. If an active key exists: refuses without `--force`, which **rotates** (the old key is retired with `valid_to=now`, never deleted). The passphrase is asked twice on a TTY. `--no-passphrase` warns. |
| `key list` / `key revoke KEY_ID --reason TEXT` / `key import PATH` | | |
| `pubkey` (alias `export-pubkey`) | `[--format ssh\|json] [--key KEY_ID] [-o FILE]` | Q-12 / D-10: the tool **only exports**; publishing is the user's job. stdout (or `-o FILE`) gets the key: `ssh` is one `ssh-ed25519 … Name <email>` line for the active key; `json` is the `keys.json` for all own keys, including retired and revoked ones. stderr always gets `key_id`, the SSH fingerprint (`SHA256:…`, identical to `ssh-keygen -lf`), and short instructions: publish the file and fingerprint in places you control (README, website, e.g. `/.well-known/sign-artifacts.pub`, GitHub); record the dates; verifiers run `sign-artifacts trust add <file>` or `verify --pubkey <file>`. |
| `trust add` / `trust list` / `trust remove` | `add SOURCE [--name]` where SOURCE is a .pub, keys.json or `ssh-ed25519 …` string | For third-party verifiers. |
| `sign PATH...` | `[-o/--out PATH] [--out-dir DIR] [--in-place] [--force] [-r/--recursive] [--include-phone] [--license ID] [--tdm/--no-tdm] [--watermark corner\|tiled\|none] [--no-watermark] [--keep-exif] [--detached] [--sidecar-only] [--key KEY_ID] [--passphrase-file F] [--jpeg-quality N] [--no-log] [--dry-run]` | Behaviour:<br>• `-o` is allowed only with a single file.<br>• Directories need `-r`. A recursive run includes supported extensions and skips `*.signed.*` and `*.sig` (FR-18, stretch). Several inputs print one line each and a summary.<br>• The output defaults to `<stem>.signed<ext>`.<br>• An already signed input is **re-signed** automatically. The old container is replaced and the notice is not re-applied; the output says so and shows the old status (FR-15).<br>• Refuses: an existing output without `--force`; out == in without `--in-place`.<br>• `--keep-exif` keeps GPS, serials and owner name (FR-8).<br>• `--dry-run` runs everything, including self-verify, but writes nothing. |
| `verify FILE...` | `[--pubkey SRC]... [--trusted-keys FILE] [--sig FILE]` | With `--pubkey`, ONLY those keys are trusted (local store ignored). One line per file: `VALID  photo.signed.png  signer="…" key=ed25519:… created=…`. |
| `inspect FILE` | | §4 |

Examples:
```sh
uv run sign-artifacts init --name "Yehuda Korotkin" --email it.is.yehuda@gmail.com --phone 053-813-8891
uv run sign-artifacts keygen
uv run sign-artifacts pubkey -o yehuda.pub                             # + fingerprint & publishing instructions on stderr
uv run sign-artifacts pubkey --format json -o keys.json               # all own keys incl. retired
uv run sign-artifacts sign photo.jpg                                   # → photo.signed.jpg
uv run sign-artifacts sign photo.jpg --watermark tiled --tdm --keep-exif
uv run sign-artifacts sign report.pdf --include-phone --license CC-BY-4.0 -o out/report.pdf
uv run sign-artifacts sign notes.md README.txt --out-dir signed/
uv run sign-artifacts sign art.webp                                    # → art.signed.webp + art.signed.webp.sig
uv run sign-artifacts sign data.zip --sidecar-only                     # → data.zip.sig
uv run sign-artifacts verify photo.signed.jpg; echo $?                 # 0
uv run sign-artifacts verify --pubkey keys.json --json report.pdf      # third party
uv run sign-artifacts inspect photo.signed.jpg
```

---

## 6. Security considerations

1. **Private key at rest:**
   - OpenSSH format, encrypted (bcrypt KDF)
   - file mode 0600, directory 0700
   - load refuses broader permissions on POSIX
   - unencrypted keys only with an explicit `--no-passphrase`, with a warning
2. **Key material never leaves memory:**
   - never logged or printed, never placed in the statement or output, no `__repr__`
   - a test greps every output, `.sig`, stdout and stderr for the 32-byte seed, its base64 and the PEM body (NFR-3)
   - Python cannot zeroize memory; this is documented
3. **Passphrase sources:** file, env, keyring, prompt (§2.3).
   - Never accepted as a CLI argument value, because it would be visible in `ps` and shell history.
   - Env vars are readable by the same user's processes; documented as a CI-only option.
4. **Trust:**
   - The embedded `pubkey` is only a diagnostic.
   - UNKNOWN_KEY can never become VALID without a trust-store or `--pubkey` entry.
   - `key_id` is always recomputed from key bytes, never taken from files.
5. **Parser hardening:**
   - All container parsers are bounded: statement ≤ 16 KiB, token ≤ 32 KiB.
   - PNG CRCs are checked.
   - JPEG segment lengths are bounds-checked.
   - The PDF tail regex is anchored.
   - JSON with duplicate keys is rejected.
   - Pillow `Image.MAX_IMAGE_PIXELS` stays at its default (decompression-bomb guard).
   - pikepdf opens with no password, and encrypted files are rejected.
6. **No parser differential on the signed region:**
   - Removal is a byte splice (PNG/JPEG), a byte prefix (PDF), or a defined text transform. The verifier never re-encodes.
   - The PDF tail may change only `/SignArtifactsSig`; every other Info key is compared.
7. **Domain separation:** the `sign-artifacts/v1\0` prefix. Statement keys are fixed (unknown keys rejected).
8. **Self-verify before write:** a bug cannot emit a file that fails `verify`. The output is atomic, and file mode bits are copied from the input.
9. **Privacy:**
   - phone gated in `Identity` (§0.5)
   - the signing log holds file names, hashes and key ids, but no phone
   - GPS, serials, MakerNote and thumbnail stripped
   - source text chunks, XMP and IPTC dropped
   - `config show` masks the phone
10. **Revocation is local data:** a verifier only learns about it by refreshing the published `keys.json`. `keys.json` is unsigned in v0.1; v0.2 signs it with the current key and cross-signs on rotation.

---

## 7. Testing strategy

Tooling: `uv run pytest` and `uv run ruff check`, plus `uv run mypy src`, in CI on macOS and Linux (Python 3.11 and 3.13). Coverage must be ≥ 80% on `src/sign_artifacts` (NFR-6).

### 7.1 Fixtures: generated, no binaries committed

`tests/conftest.py`:
- `home` (a tmp `SIGN_ARTIFACTS_HOME`)
- `identity` ("Test Author", "author@example.invalid", phone "000-000-0000")
- `keystore`, using `--no-passphrase`, plus a second key, `other_key`
- `fixed_now = 2026-01-02T03:04:05Z`, passed via the `now=` API argument

`tests/fixtures.py` builders:
- `make_png(mode="RGB"|"RGBA"|"P"|"L", size=(640,480), with_text_chunks=True, with_exif_gps=True)`
  - the `eXIf` contains GPS, BodySerialNumber, MakerNote and IFD1
- `make_jpeg(with_exif_gps=True, orientation=6, icc=True, cmyk=False)`
- `make_webp(lossless: bool, animated=False)`
- `make_apng()`
- `make_pdf(pages=3, rotate=(0,90,180,270), cropbox_offset=True, inherited_resources=True, encrypted=False, with_sig_field=False, pdfa=False)`, built with pikepdf from raw content streams
- `TEXT_CASES`:
  - LF, CRLF, no final newline, BOM
  - shebang, coding cookie
  - Markdown front matter
  - Hebrew content
  - content containing a fake BEGIN line
  - empty file

### 7.2 Unit tests

- `statement`: round-trip, duplicate key rejected, unknown key rejected, float rejected, token decode limits, 4th segment ignored.
- `keys`:
  - `key_id` vector
  - SSH fingerprint equals `ssh-keygen -lf` (oracle, skip if absent)
  - perms 0600
  - wrong passphrase fails
  - rotate/revoke state
- `text` canon:
  - the §3.1 invariants
  - Hypothesis property: for random text `t`, `canon(sign(t))` is stable under EOL/BOM changes
- `png`/`jpeg` codecs: parse→serialize identity on generated files; CRC errors; segment bounds.
- `pdf_stamp`: the four rotation matrices put the text bbox inside the visual bottom 30 pt. Checked with pypdf `extract_text` with a visitor that collects positions.
- `exif`: after sanitize, no GPS IFD, no 0xA430/0xA431/0xA435/0x927C, no IFD1; Artist and Copyright present.

### 7.3 Round-trip per format (each × {fresh, re-sign of a signed file, `--detached`, `--include-phone`, `--watermark none/tiled`, `--tdm`, `--keep-exif`})

`sign → verify == VALID`, and additionally:
- input hash unchanged
- image dimensions unchanged
- the pixels in the notice region differ from the input
- PNG pixels outside the notice region are equal (lossless, NFR-8)
- `inspect` shows the name and notice
- signing twice gives exactly one container and VALID (FR-15)
- XMP contains `plus:DataMining` only with `--tdm` (FR-4)
- `--keep-exif` retains the GPS and serial tags
- a GPS warning is emitted when GPS was stripped (FR-8)
- for PDF: `pikepdf.open(out).check()` returns no errors, the page count is unchanged, pypdf opens the file, and `extract_text` contains the footer on every page

### 7.4 Tamper matrix (each embedded format)

| Mutation | Expected |
|---|---|
| Flip 1 byte inside the signed region (pixel data / text body / PDF content) | INVALID / HASH_MISMATCH |
| Change one character of the statement in the token | INVALID / BAD_SIGNATURE (or MALFORMED) |
| Text: edit the `Signer:` footer line | INVALID / HEADER_MISMATCH |
| Remove the container | UNSIGNED |
| Duplicate the container | INVALID / MULTIPLE_SIGNATURES |
| PDF: append a second incremental update (pikepdf/pypdf incremental save, or a hand-made one) | INVALID / MODIFIED_AFTER_SIGNING |
| PDF: tail changes `/Author` | INVALID / MODIFIED_AFTER_SIGNING |
| Verify with `--pubkey other_key` | UNKNOWN_KEY, `embedded_key_consistent=True` |
| Key revoked in the trust store | INVALID / KEY_REVOKED |
| Retired key, `created` ≤ `valid_to` | VALID |
| Text: CRLF↔LF conversion, BOM added | VALID |
| JPEG re-encoded by Pillow / metadata stripped | UNSIGNED or INVALID (never VALID) |
| WebP: modify file, keep `.sig` | INVALID / HASH_MISMATCH |

### 7.5 Policy tests

- **PII:**
  - Without `--include-phone`, the phone string is absent from the raw output bytes, the decompressed PDF streams (via pikepdf), the decoded statement, the XMP and the EXIF.
  - With the flag, it is present in the statement and the XMP.
- **Secrets:** private key bytes and PEM never appear in outputs or in captured stdout/stderr.
- **Source grep:** `src/` and `tests/` contain none of `Korotkin`, `it.is.yehuda`, `813-8891`.
- **Licenses:** a test reads `importlib.metadata` for the runtime deps and asserts that no license string contains "GPL" (this covers GPL, AGPL and LGPL; none is expected).
- **CLI:** exit codes for each status; `--json` schema; refusing to overwrite; `--in-place`; unsupported extension → exit 5 and no output file (FR-16).
- **Notice golden files** (FR-3/FR-4): default, with `verify_url`, without `verify_url` (no "Authenticity" sentence), TDM on/off, CC license, year range `2024–2026`.
- **Repo hygiene:** `.gitignore` covers `*.key` and `keys/`; `fonts/LICENSE-DejaVu.txt` exists.
- **Signing log** (FR-17, stretch): one appended line per sign; existing lines are byte-identical afterwards; `--no-log` appends nothing.

### 7.6 Oracle tests (`@pytest.mark.oracle`, skipped if the tool is absent)

- `exiftool -j`: JPEG/PNG/WebP show `Artist`, `Copyright`, `XMP-dc:Rights`, `XMP-dc:Creator` and `XMP-xmpRights:Marked`, and **no** `GPS*`, `SerialNumber` or `LensSerialNumber`. PDF shows `Author` and `Rights`.
- `qpdf --check out.pdf` (CLI, optional; `pikepdf.check()` is the always-on equivalent).
- `ssh-keygen -lf keys/<id>.pub` fingerprint equality.

### 7.7 Benchmark (`@pytest.mark.slow`)

Sign and verify within 5 s each (NFR-7) for:
- a generated 20 MB PNG (about 3000×2400 noise)
- a 100-page PDF

---

## 8. Implementation order (milestones; each ends green on ruff, mypy and pytest)

| M | Scope | Done when |
|---|---|---|
| M0 | `uv init --package`, pyproject (§1.2), CI workflow, `cli.main` with `--version`, `errors.py`, PII-grep + license tests | `uv run sign-artifacts --help` works |
| M1 | `paths`, `config` (+ `init`, `config show/path/set`), `notice` (license phrases, extended notice, verify_url, TDM) | config round-trip; templates reject `{phone}`; FR-3/FR-4 golden files |
| M2 | `keys`, `signer`, `trust` (+ `keygen`, `key *`, `pubkey`, `trust *`) | FR-2, rotate/revoke tests |
| M3 | `statement`, `armor`, `verify` core, `sidecar`, `pipeline` (self-verify, atomic write), `sign --sidecar-only`, `verify` for any file | first end-to-end vertical slice; exit codes |
| M4 | `text` handler (.txt/.md), auto-sidecar for JSON/non-UTF-8, automatic re-sign | FR-5, FR-15, NFR-9, text tamper tests |
| M5 | `image_common` (corner + tiled, bundled font), `exif`, `xmp`, `png` | FR-6/7/8 for PNG; PNG tamper tests |
| M6 | `jpeg` | FR-6/7/8 for JPEG |
| M7 | `webp` (sidecar) | WebP round-trip; resolve the `xmp=` question (§10) |
| M8 | `pdf_stamp`, `pdf` metadata, `pdf_incremental` writer + validator | FR-9/10/11 for PDF; full PDF tamper matrix |
| M9 | `inspect`, verify human output + `--json`, multi-file `sign`/`verify` | FR-12/13/14 |
| M10 | *(stretch)* `signlog`, `-r` directories, code comment styles (D-6) | FR-17, FR-18 |
| M11 | Oracle tests, benchmark, README (install, keygen, publishing pubkey + fingerprint, sign, verify, rotation, dependency license table, limits: "proves unmodified + key possession, not authorship or date; copyright exists without the tool; not legal advice"; social media strips metadata; JPEG re-encode) | NFR-7, NFR-10, NFR-11 |

---

## 9. Extension points (designed, not built)

| Future | Hook |
|---|---|
| RFC 3161 TSA / OpenTimestamps | `TimestampProvider.stamp(sig) -> bytes` stored in the token's reserved 4th segment / armor `Timestamp:` line. Verifiers already ignore it. |
| PAdES (pyHanko) | `PostProcessor` after `embed_signature`. It must run last, and our tail must precede it. Our verifier would then need `pdf-incremental/v2`, which allows a following signature update. |
| C2PA | New handler variant. Both systems exclude only their own box, so they cannot both be "last". v2 canons must also exclude the C2PA JUMBF (APP11 `JP`) or the `caBX` chunk. |
| WebP embedded, TIFF, HEIC | New `FormatHandler` + canon id; registry only. |
| IPTC-IIM (APP13), D-11 | Extra step in `jpeg.apply_metadata`. Hand-written writer; no pyexiv2/exiv2 (GPL). |
| Hebrew notices | `notice.py` language field. Pillow+raqm for images; embedded TTF font for the PDF footer. |
| Hardware keys | Alternative `Signer` implementation. |
| Signed `keys.json` / rotation cross-signature | `trust.py` |

---

## 10. Unverified APIs and fallbacks

| # | Item (source) | Status | Decision / fallback |
|---|---|---|---|
| U-1 | Pillow `save(..., xmp=...)` (technical.md §3.2) | Unverified for 11–13.x per format | **Not used for PNG/JPEG.** XMP is inserted at byte level (§3.2, §3.3), which is deterministic and needs no kwarg. Used only for WebP. At M7, test `exiftool`/re-open for the XMP. If it is absent, skip WebP XMP with a warning (EXIF still written); the RIFF `XMP ` chunk writer comes in v0.2. |
| U-2 | pypdf incremental API `PdfWriter(..., incremental=True)` (technical.md §4.1/4.4) | Unverified | **Not used.** We write the incremental update ourselves (§3.5, about 60 lines). The verifier needs a strict tail grammar anyway. pypdf is a dev-only oracle. |
| U-3 | `pikepdf.Object.unparse()` for the copied Info dict | Believed stable (pikepdf ≥ 8) | Fallback: our own serializer for Info values. Info values are strings/names/dates only: `(...)` with escaping, or `<FEFF…>` hex for non-Latin-1. |
| U-4 | `pikepdf.Page.add_resource(..., prefix=)`, `Page.contents_add(..., prepend=)` | Believed stable | Fallback: edit the `/Resources /Font` dict directly with a generated unique name; wrap `/Contents` in an array `[q-stream, *old, Q+stamp-stream]`. |
| U-5 | `Image.Exif.tobytes()` output prefix, and whether deleting nested IFDs (GPS 0x8825, Exif 0x8769 tags) is reflected | Partly verified | The test asserts both. Fallback: drop the source EXIF entirely and write a minimal hand-built TIFF (IFD0: Artist, Copyright, Orientation) with `struct`. |
| U-6 | Bundled DejaVuSans via `ImageFont.truetype` | Standard | Fallback if the packaged font file is missing: `ImageFont.load_default(size=)` (Pillow ≥ 10.1) with a warning. |
| U-7 | pikepdf save ends with `%%EOF\n`, has classic xref with `ObjectStreamMode.disable`, and gives a stable `/ID` with `deterministic_id` | Believed | The post-condition asserts it. The validator accepts any EOL after `%%EOF`. |
| U-8 | Facebook/Instagram keep IPTC (technical.md §3.5) | Unverified, reported | Not relied upon. Legacy IIM is future work (D-11). |
| U-9 | PLUS `DataMining` value URI `http://ns.useplus.org/ldf/vocab/DMI-PROHIBITED` and pikepdf accepting a Clark-notation key for an unregistered namespace | Check against the IPTC/PLUS spec at M5/M8 | Fallback: `pikepdf.models.PdfMetadata.register_xml_namespace(uri, "plus")` before setting it. The value constant lives in one place (`xmp.py`). |

---

## 11. Architect decisions for the user to know

- **AD-1:** no `sa` console alias. It collides with `sa(8)` on Linux and macOS. The only entry point is `sign-artifacts`.
- **AD-2 (= D-11):** no pyexiv2 or exiftool at runtime (exiv2 is GPL). The rights fields go through XMP (dc, xmpRights, IPTC Core, plus) and EXIF. Legacy IPTC-IIM is future work. PNG also gets iTXt.
- **AD-3:** pypdf is dropped at runtime. pikepdf does metadata and the footer, and our own ~60-line writer produces the PDF incremental update.
- **AD-4:** CMYK JPEGs, APNG, animated WebP, encrypted PDFs and already-signed PDFs are rejected. `--sidecar-only` remains available for them.
- **AD-5:** WebP is supported, but its signature is always a `.sig` sidecar in v0.1. Notice and metadata are embedded.
- **AD-6:**
  - JPEG is re-encoded (quality 95, 4:4:4) **only** when a watermark is drawn. Metadata is written at byte level.
  - Source XMP, IPTC and PNG text chunks are dropped. EXIF is kept minus GPS, serials, MakerNote and the thumbnail. The thumbnail is always dropped, because it would leak the un-watermarked image.
- **AD-7:** re-signing (automatic for already signed inputs, FR-15) replaces the container and refreshes the metadata, but never re-applies the visible notice, to avoid double watermarks and footers.
- **AD-8:** the PDF footer is Latin-1/WinAnsi Helvetica in v0.1. Non-Latin-1 names fail with a clear error. The footer is tagged as a pagination artifact. It is centered, 7 pt, gray, and rotation-aware.
- **AD-9:** revoking a key invalidates all of its signatures. Retiring a key (rotation) keeps old signatures valid.
- **AD-10:** CLI framework: `click` rather than typer (fewer dependencies). Exit codes: 0 VALID, 1 INVALID, 3 UNSIGNED, 4 UNKNOWN_KEY (shown as "UNTRUSTED KEY"), 5 error, 2 usage.
- **AD-11:** pikepdf is MPL-2.0, a file-level weak copyleft. This is compatible with MIT distribution and is not GPL/AGPL, so it satisfies D-9.
- **AD-12:** for encrypted or already-signed PDFs (FR-10), the error suggests `--sidecar-only`, not `--detached`. `--detached` still rewrites the PDF (footer + metadata) and would break the existing signatures; `--sidecar-only` leaves the bytes untouched.
- **AD-13:** `.json`, `.ipynb` and non-UTF-8 text files are signed sidecar-only automatically, with a warning (A-4). Unknown binary types need an explicit `--sidecar-only`; otherwise they fail (FR-16).
- **AD-14 (D-12, D-13):** `notice.verify_url` is empty by default, and the "Authenticity can be verified…" sentence appears only when it is set. The license defaults to "All rights reserved" (`--license` or config to change). The TDM reservation (`plus:DataMining` + one notice sentence + `tdm_reserved` in the statement) is off by default (`--tdm` or config `tdm_reservation`).
- **AD-15:** the watermark font is bundled DejaVu Sans (NFR-9). `tiled` mode is in v0.1 (FR-6) and draws the corner mark over a diagonal repeat at 20% opacity.

---

## Deviations (recorded during v0.1 implementation, reconciled with rev 2)

Each item below departs from, or makes concrete, something in §1–§11 (rev 2). Everything else follows the blueprint as written. The rev-2 additions are implemented as specified: automatic re-sign, `pubkey` (alias `export-pubkey`), `verify_url`, `tdm_reservation`/`--tdm`, the tiled watermark, bundled DejaVu Sans, verify display labels, the signing log and `sign -r`. Items made obsolete by rev 2 were removed: the `--detached` hint for JSON, `--no-watermark` suppressing the PDF footer, and the "not implemented" list.

**Interfaces**
- **DV-1, handler signatures.** Every `FormatHandler` method takes an extra trailing `path: Path` argument. Examples are `check_supported(data, path)` and `signed_content(data, ext, st, path)`. The text handler needs it to pick the comment style from the extension at both sign and verify time. `Registry.detect` takes an optional `warnings` list for the magic/extension mismatch warning.
- **DV-2, KeyStore API.**
  - `rotate(old_key_id, *, passphrase, comment, now)` takes the key to retire.
  - `import_private(path, source, *, comment, now, store_passphrase)` re-encrypts the imported key with a new passphrase.
  - `retire(key_id, now)` was added.
  - `revoke` also sets `valid_to` if it is unset.
  - `list()` sorts by `(valid_from, retired-first, key_id)`, so ordering is stable when rotation happens within one second.
- **DV-3, keys.json entries.** An entry may carry optional per-key `name`/`email`. The trust store uses them for third-party keys. `pubkey --format json` omits them because `owner` covers them, so the published file matches §2.4 exactly.
- **DV-4, token 4th segment.** Implemented as `sa1.<statement>.<sig>[.<evidence>]`, i.e. at most three dot-separated parts after the `sa1.` prefix. The evidence part must be valid base64url and is ignored.
- **DV-5, `--sidecar-only` output.** `-o` sets the `.sig` path. `--out-dir` puts `<name>.sig` there. The default is `<input>.sig`, which is also the path for the automatic sidecar (AD-13).
- **DV-6, output extension.** `sign -o` refuses an output whose extension differs from the input's. The comment style and format are derived from the extension, so changing it would break self-verify.

**Re-sign, log, CLI (rev 2)**
- **DV-7, re-sign reporting (FR-15).**
  - The previous signature's status is computed by `verify_bytes` before stripping. The CLI passes the local trust store. The library default is the signer's own key only, so an old signature by another key reports UNKNOWN_KEY there.
  - For a detached input, an existing `<input>.sig` is read to report its status.
  - The status is shown as `re-signed … (previous signature: <status>)` and in `--json` as `resigned`/`previous_status`.
  - `SignOptions.resign` can still be set by API callers to force re-sign mode. The `--resign` CLI flag is gone, as rev 2 dropped it.
- **DV-8, "already signed" detection.**
  - Besides an embedded container, a file counts as already signed, and is re-signed rather than re-watermarked, if it contains the `urn:sign-artifacts:xmp:1.0/` XMP namespace or the text header line `Signed with sign-artifacts (key `.
  - Without this, WebP and `--detached` outputs (no embedded container) would get a second watermark or footer.
  - The PDF XMP therefore also gets `sa:KeyId`, as the image XMP does.
- **DV-9, verify output.**
  - Default output is the §4 labelled block.
  - `-q` prints the §5 one-line form (`<display>  <file>  signer="…" key=… created=…`).
  - `--json` has all the §4 fields plus `display` (e.g. `UNTRUSTED KEY`) and `embedded_key_consistent`.
  - The `license:` line shows the license phrase, plus "Text and data mining reserved." when `tdm_reserved`.
  - `fingerprint` is that of the trusted key, or of the statement's (untrusted) pubkey when the key is unknown.
  - INVALID results also print a `reason:` line with the detail.
- **DV-10, `pubkey` stderr.** With `--format json`, the Key-Id, status and fingerprint of every own key go to stderr, not just the active key's.
- **DV-11, signing log details.** The log is opened with `os.open(O_APPEND|O_CREAT, 0o600)` and fsync'd. `--dry-run` writes no log line. `token_sha256` is the SHA-256 of the ASCII token.
- **DV-12, `-r` scope.** Recursion includes the extensions of all registered handlers plus `.json`/`.ipynb`, which go to the automatic sidecar. `-o` with a directory argument is a usage error.

**Text (§3.1)**
- **DV-13, XML/SVG footer.** XML forbids `--` inside comments. The `-----BEGIN…` lines and base64url `-` characters would make a signed `.xml`/`.svg` malformed. For `.xml` and `.svg` (new style `xml`), the footer is therefore wrapped in a processing instruction, `<?sign-artifacts` … `?>`. The header stays a `<!-- -->` comment. Signing is refused if the notice text itself contains `--`. `.html`/`.htm` keep the `markup` style. A test parses the signed XML/SVG with ElementTree.
- **DV-14, coding cookie.** The PEP 263 coding-line skip applies only to `hash`-prefix styles. Otherwise a Markdown heading such as `# Encoding: …` would be misread as a coding line.
- **DV-15, container location (clarifies step 4).** A `BEGIN`…`END` pair that is followed by more non-whitespace content is treated as file content, not as a container, so the result is UNSIGNED rather than MALFORMED. This lets files that quote an armor block be signed. A trailing `BEGIN` with no `END` after it is still MALFORMED.
- **DV-16, header wrapping.** `textwrap.wrap` is called with `break_on_hyphens=False` in addition to `break_long_words=False`, so license and verify URLs (`by-nc-nd/4.0`) are never split across lines.

**Images (§3.2–§3.7)**
- **DV-17, EXIF carry-over.** The watermark re-encode passes no `exif=`. Instead, PNG/JPEG `apply_notice` re-inserts the source EXIF at byte level, with Orientation already set to 1 when the image was transposed. `apply_metadata` then sanitizes it as specified, and `sanitize_exif(..., transposed=False)` is used.
- **DV-18, sanitize_exif.** Builds a fresh `Image.Exif` and copies IFD0, Exif-IFD and (with `--keep-exif`) GPS tags into it, rather than deleting from a copy. IFD1 and the Interop IFD are therefore never written. If the source EXIF cannot be copied, the minimal U-5 fallback (Artist/Copyright only) is used with a warning. `ascii_fold` also maps `— ‘ ’ “ ” … ®`, beyond the `© – ·` listed in §3.7.
- **DV-19, JPEG optimize fallback.** Pillow sizes the `optimize=True` output buffer at w×h bytes below q95. That is too small for high-entropy 4:4:4 images and fails with "Suspension not allowed here". On that `OSError` the encoder retries with `optimize=False` (same quality, slightly larger file).
- **DV-20, watermark fit.** The fit loop also checks the text height against the image height. In tiled mode, the tile layer is drawn without stroke, grid step `(1.6·tw, 4·th)`, rotated 30°, as specified. Its last row/column offsets start one step before 0, so the rotated layer leaves no empty corner.
- **DV-21, WebP save.** Notice and metadata are written in a single Pillow save inside `apply_metadata`; `apply_notice` is a no-op. When re-signing or with `--watermark none`, a lossy WebP is re-encoded once to rewrite metadata, with a warning.

**PDF (§3.5)**
- **DV-22, preserving docinfo.** `open_metadata(update_docinfo=True)` silently deleted existing docinfo keys (`/Title`, `/Producer`) that the XMP lacked. `apply_metadata` therefore first calls `load_from_docinfo` (with the pikepdf UserWarning silenced), then restores any original docinfo key that went missing, then sets `/Author`, `/Copyright` and `/Rights`.
- **DV-23, validate_tail.**
  - Two extra checks: the full file's trailer `/Size` must equal the signed revision's, and `/Prev` must equal the signed revision's `startxref`.
  - The pikepdf semantic checks (step 3) are skipped when `H(Bp[:L])` does not match. The prefix is returned and the verifier reports HASH_MISMATCH, as the §7.4 matrix expects for a flipped content byte.
  - Shared indirect `/Resources` and `/Font` dicts are copied per page before adding the footer font, so other pages are not mutated through a shared dict.

**Other**
- **DV-24, PNG trailing data.** The PNG parser rejects data after `IEND`.
- **DV-25, §10 resolutions.** Each item below was checked in a scratch test against Pillow 13.0.0 and pikepdf 10.17.0:
  - U-1: Pillow writes the WebP `XMP ` chunk.
  - U-3: `Dictionary.unparse()` works.
  - U-4: `add_resource(prefix=)` and `contents_add(prepend=)` work.
  - U-5: `Exif.tobytes()` returns the `Exif\0\0` prefix and reflects nested-IFD edits.
  - U-6: bundled DejaVu Sans 2.37 loads with `truetype`. If the file is missing, a `load_default(size=)` fallback with a warning is used and tested.
  - U-7: the save ends with `%%EOF\n` and has a classic xref.
  - U-9: pikepdf accepts the Clark-notation key, but writes the prefix `ns0:`. The fallback `PdfMetadata.register_xml_namespace` is therefore applied for `plus` and `sa`, giving readable `plus:DataMining`/`sa:KeyId`.
  - The pikepdf ≥10 integrity check is `Pdf.check_pdf_syntax()`, which the tests use; `Pdf.check()` no longer exists.
- **DV-26, the bundled font file.** `fonts/DejaVuSans.ttf` is the unmodified DejaVu Sans 2.37 TTF (sha256 `7da195a7…8954`), taken from a local conda `poppler` font package. `fonts/LICENSE-DejaVu.txt` is the DejaVu 2.37 license text, taken from the OpenJDK legal notices. There was no network access to fetch them from upstream. Re-download both from dejavu-fonts.github.io before release if provenance matters.

## Changelog: security review fixes (docs/SECURITY_REVIEW.md)

The token, statement and container formats are **unchanged**. Files signed earlier keep verifying if they were produced by this tool. Every fix tightens what the verifier accepts. Each item has a regression test in `tests/test_security.py`, ported from the reviewer's PoC.

- **SR-C1, armor injection (C-1).**
  - `armor.parse_lines` is a closed grammar. The block (prefix removed) must equal `render_lines()` of its own statement, signature and fields, line for line, with 64-character chunks and fixed order. Unknown lines, re-chunking and reordering are MALFORMED.
  - Any C0/C1 control, DEL, U+0085, U+2028/U+2029 or bidi control inside the block is MALFORMED.
  - For wrapped styles, the `open`/`close` wrapper lines are mandatory around the block.
  - Sidecars use the same parser.
  - Signing refuses a footer whose lines contain the style's comment-closing sequence (`-->`, `*/`, `?>`).
  - Only trailing blank or whitespace lines and EOL/BOM differences are tolerated; they cannot carry content.
- **SR-H1, terminal injection (H-1).**
  - `Statement.parse` rejects those same unsafe characters in every string, recursively, including keys and `ext`. Signing therefore cannot produce them either, since the pipeline re-parses its own statement.
  - Config validation rejects them in name, email, phone, url, verify_url, license_text and templates.
  - `render_human`, `summary_line`, `inspect` and every CLI warning or error escape file-derived strings (`\xNN`/`\uNNNN`).
  - Non-VALID results label the signer "(claimed, NOT verified)" and repeat the verdict on the last line (`result: <verdict> (not verified)`).
- **SR-M1, PDF tail (M-1, L-1).** `validate_tail(bp, st, token)` requires `bp == append_signature(bp[:L], token)` byte for byte, after the hash check.
  - This rejects duplicate keys, extra objects, whitespace changes and any further update.
  - Only the prefix is parsed by qpdf. The verifier no longer opens the full file a second time to check semantics.
  - Compatibility note: the expected Info line is produced by pikepdf's `unparse()`. A future pikepdf that serialized Info values differently would make *old* PDFs report MODIFIED. pikepdf is pinned `<11`; re-check this before raising the pin.
- **SR-M2, sticky revocation (M-2, QA-01).**
  - `TrustStore.add` merges: a locally revoked key stays revoked (with its reason and date), `valid_to` only narrows, and `valid_from` only moves later. It returns warnings, which `trust add` prints.
  - `trust add --allow-downgrade` is the explicit override. QA's `test_trust_add_does_not_unrevoke` now passes, and its xfail marker was removed.
- **SR-M3, decompression limits (M-3, L-6).**
  - The PNG signature iTXt is never inflated. Its compression flag is checked first, its size is capped at MAX_TOKEN, and the token must be ASCII.
  - Other iTXt chunks inflate through `bounded_inflate` (1 MiB). Oversized chunks are shown as empty.
  - XMP packets over 1 MiB are not summarized. A PDF XMP stream for `inspect` is checked with a bounded inflate, and is skipped if it uses a non-Flate or chained filter.
  - Pillow's `DecompressionBombWarning` is raised as an error while decoding for signing.
- **SR-M4, retired private keys (M-4).**
  - `KeyStore.rotate`/`retire` delete the retired private key file (overwritten with random bytes, fsync, unlink). The public key, state and trust entries are kept, so old files still verify.
  - `keygen --force --keep-old-key` keeps it, with a warning.
  - The new key is generated *before* the old one is retired, so a failed generation loses nothing.
  - `key import --force` also deletes the retired private key.
  - Revoke a retired key if it ever leaked.
- **SR-L2, binding the format and name (L-2).**
  - Format and canon were already bound: they are fields of the signed statement, and verify step 5 checks them against the detected handler. The content hash is signed together with them, so no hash-level change is needed.
  - The *extension class* is now bound **without a format change**, through the signed `statement.filename`. For text, if the comment style implied by the signed name differs from the current name's style (e.g. `.md` → `.html`), the result is INVALID/FORMAT_MISMATCH ("renaming changes how it renders").
  - Same-style renames (`.md` → `.markdown`) stay VALID with a warning. For other formats, a different extension or basename is a warning.
  - Renames between styles with different block layouts (`.txt` → `.html`) already fail as MALFORMED, through SR-C1.
- **SR-L3, removal reported as INVALID (L-3).**
  - Text: a genuine, decodable signature block followed by extra content is INVALID/MODIFIED_AFTER_SIGNING, not UNSIGNED. A document that merely quotes a non-decodable block stays UNSIGNED.
  - PDF: if the newest `/Info` lacks `/SignArtifactsSig` but an older revision carries `/SignArtifactsSig (sa1.`, the result is INVALID/MODIFIED_AFTER_SIGNING.
- **SR-L4, passphrases (L-4).**
  - `--passphrase-file` must be mode 0600 or stricter and owned by the user, like the key file.
  - Loading an unencrypted private key for `sign` prints a warning every time.
  - `$SIGN_ARTIFACTS_PASSPHRASE` is still read and left in the environment: it is documented as CI-only, and it is not popped because library callers may sign several times.
- **SR-L5, file safety (L-5, I-4, I-5).**
  - `TrustStore.load` refuses a trust store, or its directory, that is group- or world-writable or owned by another user. This also applies to `--trusted-keys`.
  - `trusted_keys.json`, `state.json` and `config.toml` are written 0600 through `paths.write_private`, which uses mkstemp for a unique temp name, then fsync and `os.replace`.
  - `ensure_private_dir` no longer chmods a directory that already exists (e.g. `--home ~`).
- **Not changed (Info items, outside the requested scope):**
  - I-1: PNG/JPEG containers can be moved within the header and still verify.
  - I-2: lone CR still counts as a newline.
  - I-6: the signing log is not hash-chained.
  - I-7: strict types in `keys.json` parsing.
  - I-8: dependency floors and pip-audit.

## Changelog: QA acceptance fixes (docs/QA_REPORT.md)

No signature-format change. All 11 strict-xfail repros in `tests/test_acceptance.py` now pass and their markers were removed. QA-09..QA-16 got new regression tests in the same file.

- **QA-01:** same fix as SR-M2 (sticky revocation).
- **QA-02, QA-03, QA-08, QA-09 (input that cannot be parsed).**
  - Handlers no longer turn a parse failure of the *file itself* into MalformedSignature. Corrupt PNG/JPEG structure, unparseable PDFs and encrypted PDFs (`PasswordError`) now raise `UnsupportedInput`, and `verify` decides what that means:
    - The bytes carry our signature marker (`sa1.` + an SA container marker): INVALID/MODIFIED_AFTER_SIGNING, "the signed file is damaged or was modified" (QA-09).
    - Else, a `.sig` sidecar exists: verify the sidecar (QA-02; e.g. an encrypted PDF signed with `--sidecar-only` verifies VALID).
    - Otherwise: an operational error, exit 5, with a valid `--json` `{"status": "ERROR"}` entry (QA-03, QA-08).
  - `verify` also maps any unexpected parser exception to exit 5, and `main()` has a last-resort handler, so a crash can never exit 1 (= INVALID).
  - `--sidecar-only` never parses the format: it only sniffs magic bytes.
  - The encrypted-PDF error carries the AD-12 `--sidecar-only` hint.
- **QA-04:** `-q/--quiet`, `--json`, `--home` and `--config` are accepted after every subcommand too, through the `common_options` decorator, which ORs them into the shared state.
- **QA-05:** INVALID results report the real pin status: `key`/`key_trusted`/`key_status` come from the trust store whatever the INVALID reason. The signer is still labelled "(claimed, NOT verified)" (SR-H1).
- **QA-06:** a 16-bit-per-channel PNG (IHDR bit depth) that is re-encoded for the watermark gets a warning. The repro image was enlarged from 64×48 to 400×300. 64×48 is too small for any readable notice, which is UnsupportedInput by §3.6 step 5 and unchanged; the generator was also made overflow-safe.
- **QA-07:**
  - If folding a name to ASCII would drop letters (e.g. Hebrew), EXIF Artist becomes `(see XMP dc:creator)` and Copyright uses the same placeholder.
  - EXIF `XPAuthor` (0x9C9D, UTF-16LE) gets the full name.
  - A warning is printed. Latin names with accents are still transliterated (é → e) without a warning.
- **QA-10:** not fixed (v0.1 notices are English-only). The README Limitations section documents that RTL names in the watermark are drawn without bidi reordering.
- **QA-11:**
  - `pubkey --json` prints JSON. `pubkey -q`/`--json` print no publishing instructions.
  - `sign --json` with one file prints an object, as `verify` does. Every sign JSON entry has `warnings`.
  - `inspect` accepts several files and prints a JSON list for more than one.
- **QA-12:** qpdf's `stream <_io.BytesIO object at 0x…>` noise is removed from PDF errors. CLI errors no longer repeat the file name that the library message already contains.
- **QA-13:** PDF XMP is opened with `update_docinfo=False`. Docinfo and XMP are each left as they were, and only our fields are written to each (docinfo `/Author /Copyright /Rights`; XMP `dc:creator dc:rights xmpRights:* plus:DataMining sa:KeyId`). This replaces DV-22's `load_from_docinfo`, which overwrote an existing XMP `dc:description` with docinfo `/Subject`.
- **QA-14:** `inspect` shows the complete text header block, all wrapped lines, found upward from the `Signed with sign-artifacts (key …)` line, and no longer picks up body lines containing ©.
- **QA-15:** `config.toml` is 0600 (`paths.write_private`, SR-L5). `.sig` sidecars are written 0644, since they are meant to be published.
- **QA-16:** a progressive source JPEG (SOF2/6/10/14) is re-encoded progressive.

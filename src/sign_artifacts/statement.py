"""Signed statement, canonical bytes, strict parse and token codec (ARCHITECTURE §2.5)."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .errors import MalformedSignature
from .textsafe import first_unsafe

DOMAIN = b"sign-artifacts/v1\x00"
TOKEN_PREFIX = "sa1."  # noqa: S105 - not a secret
MAX_STATEMENT = 16 * 1024
MAX_TOKEN = 32 * 1024
TYPE = "sign-artifacts/statement"

FORMATS = frozenset({"text", "png", "jpeg", "webp", "pdf", "binary"})
CANONS = frozenset(
    {"text/v1", "png-chunk/v1", "jpeg-app11/v1", "pdf-incremental/v1", "detached/v1"}
)
_KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{16}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CREATED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")

_REQUIRED: dict[str, type] = {
    "v": int,
    "type": str,
    "alg": str,
    "key_id": str,
    "pubkey": str,
    "signer": dict,
    "notice": str,
    "license": str,
    "created": str,
    "format": str,
    "canon": str,
    "hash_alg": str,
    "content_hash": str,
    "content_length": int,
    "filename": str,
    "tool": str,
}
_OPTIONAL: dict[str, type] = {"license_url": str, "tdm_reserved": bool, "ext": dict}
_SIGNER_KEYS = {"name": True, "email": True, "phone": False, "url": False}


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    if not _B64URL_RE.match(s) or len(s) % 4 == 1:
        raise MalformedSignature("invalid base64url")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64url_encode(out) != s:
        raise MalformedSignature("non-canonical base64url")
    return out


def fmt_created(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_created(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


@dataclass(frozen=True)
class Statement:
    key_id: str
    pubkey: str
    signer: dict[str, str]
    notice: str
    license: str
    created: str
    format: str
    canon: str
    content_hash: str
    content_length: int
    filename: str
    tool: str
    license_url: str | None = None
    tdm_reserved: bool = False
    ext: dict[str, Any] = field(default_factory=dict)
    v: int = 1
    type: str = TYPE
    alg: str = "ed25519"
    hash_alg: str = "sha256"

    @property
    def created_dt(self) -> datetime:
        return parse_created(self.created)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {k: getattr(self, k) for k in _REQUIRED}
        d["signer"] = {k: v for k, v in self.signer.items() if v}
        if self.license_url:
            d["license_url"] = self.license_url
        if self.tdm_reserved:
            d["tdm_reserved"] = True
        if self.ext:
            d["ext"] = self.ext
        return d

    def to_bytes(self) -> bytes:
        raw = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if len(raw) > MAX_STATEMENT:
            raise MalformedSignature("statement too large")
        return raw

    @classmethod
    def parse(cls, raw: bytes) -> Statement:
        if len(raw) > MAX_STATEMENT:
            raise MalformedSignature("statement too large")
        try:
            text = raw.decode("utf-8", errors="strict")
            d = json.loads(
                text, object_pairs_hook=_no_dupes, parse_float=_no_float, parse_constant=_no_float
            )
        except (UnicodeDecodeError, ValueError) as e:
            raise MalformedSignature(f"statement is not valid JSON: {e}") from None
        if not isinstance(d, dict):
            raise MalformedSignature("statement must be an object")
        _check_strings(d)
        unknown = set(d) - set(_REQUIRED) - set(_OPTIONAL)
        if unknown:
            raise MalformedSignature(f"unknown statement keys: {sorted(unknown)}")
        for k, t in _REQUIRED.items():
            if k not in d:
                raise MalformedSignature(f"statement missing {k!r}")
            _check_type(k, d[k], t)
        for k, t in _OPTIONAL.items():
            if k in d:
                _check_type(k, d[k], t)
        if d["v"] != 1 or d["type"] != TYPE:
            raise MalformedSignature("unsupported statement version/type")
        if d["alg"] != "ed25519" or d["hash_alg"] != "sha256":
            raise MalformedSignature("unsupported alg/hash_alg")
        if not _KEY_ID_RE.match(d["key_id"]):
            raise MalformedSignature("malformed key_id")
        if not _HASH_RE.match(d["content_hash"]):
            raise MalformedSignature("malformed content_hash")
        if not _CREATED_RE.match(d["created"]):
            raise MalformedSignature("malformed created")
        try:
            parse_created(d["created"])
        except ValueError:
            raise MalformedSignature("malformed created") from None
        if d["format"] not in FORMATS or d["canon"] not in CANONS:
            raise MalformedSignature("unknown format/canon")
        if d.get("tdm_reserved") is False:
            raise MalformedSignature("tdm_reserved must be omitted when false")
        if d["content_length"] < 0:
            raise MalformedSignature("negative content_length")
        signer = d["signer"]
        for sk, val in signer.items():
            if sk not in _SIGNER_KEYS or not isinstance(val, str):
                raise MalformedSignature(f"bad signer field {sk!r}")
        for sk, req in _SIGNER_KEYS.items():
            if req and sk not in signer:
                raise MalformedSignature(f"signer missing {sk!r}")
        if len(b64url_decode(d["pubkey"])) != 32:
            raise MalformedSignature("pubkey must be 32 bytes")
        return cls(
            key_id=d["key_id"],
            pubkey=d["pubkey"],
            signer=dict(signer),
            notice=d["notice"],
            license=d["license"],
            created=d["created"],
            format=d["format"],
            canon=d["canon"],
            content_hash=d["content_hash"],
            content_length=d["content_length"],
            filename=d["filename"],
            tool=d["tool"],
            license_url=d.get("license_url"),
            tdm_reserved=bool(d.get("tdm_reserved", False)),
            ext=d.get("ext", {}),
        )


def _check_strings(obj: object, where: str = "statement") -> None:
    """H-1: no control, line-separator or bidi characters in any string (keys included)."""
    if isinstance(obj, str):
        bad = first_unsafe(obj)
        if bad is not None:
            raise MalformedSignature(f"{where} contains control character U+{ord(bad):04X}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _check_strings(k, where)
            _check_strings(v, f"{where}.{k}")
    elif isinstance(obj, list):
        for v in obj:
            _check_strings(v, where)


def _check_type(k: str, v: object, t: type) -> None:
    if t is int:
        ok = isinstance(v, int) and not isinstance(v, bool)
    else:
        ok = isinstance(v, t)
    if not ok:
        raise MalformedSignature(f"statement field {k!r} has wrong type")


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise MalformedSignature(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_float(s: str) -> Any:
    raise MalformedSignature(f"non-integer number {s!r} not allowed")


def signing_input(statement_bytes: bytes) -> bytes:
    return DOMAIN + statement_bytes


def encode_token(statement_bytes: bytes, sig: bytes) -> str:
    return TOKEN_PREFIX + b64url_encode(statement_bytes) + "." + b64url_encode(sig)


def decode_token(token: str) -> tuple[bytes, bytes]:
    if len(token) > MAX_TOKEN:
        raise MalformedSignature("token too large")
    if not token.isascii() or not token.startswith(TOKEN_PREFIX):
        raise MalformedSignature("not a sign-artifacts token")
    parts = token[len(TOKEN_PREFIX) :].split(".")
    if len(parts) not in (2, 3):  # optional 3rd part = reserved evidence segment
        raise MalformedSignature("token must have 2 or 3 segments after the prefix")
    stmt = b64url_decode(parts[0])
    sig = b64url_decode(parts[1])
    if len(parts) == 3:
        b64url_decode(parts[2])  # must be well-formed, but is ignored
    if len(sig) != 64:
        raise MalformedSignature("signature must be 64 bytes")
    if not stmt or len(stmt) > MAX_STATEMENT:
        raise MalformedSignature("bad statement length")
    return stmt, sig

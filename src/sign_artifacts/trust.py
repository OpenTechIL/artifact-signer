"""Trust store of pinned public keys; keys.json import/export (ARCHITECTURE §2.4)."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from . import paths
from .errors import KeyStoreError
from .keys import (
    KeyRecord,
    fmt_time,
    key_id_for,
    openssh_public_line,
    parse_openssh_public,
    parse_time,
)

KEYS_TYPE = "sign-artifacts/keys"
_COMMENT_RE = re.compile(r"^\s*(?P<name>.*?)\s*<(?P<email>[^<>\s]+)>\s*$")


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_raw: bytes
    name: str | None = None
    email: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    revoked: bool = False
    revoked_at: datetime | None = None
    reason: str | None = None

    @property
    def pubkey_b64url(self) -> str:
        return base64.urlsafe_b64encode(self.public_raw).decode().rstrip("=")

    def to_json(self) -> dict[str, Any]:
        comment = ""
        if self.name and self.email:
            comment = f"{self.name} <{self.email}>"
        elif self.name or self.email:
            comment = self.name or self.email or ""
        return {
            "key_id": self.key_id,
            "alg": "ed25519",
            "pubkey": openssh_public_line(self.public_raw, comment),
            "name": self.name,
            "email": self.email,
            "valid_from": fmt_time(self.valid_from),
            "valid_to": fmt_time(self.valid_to),
            "revoked": self.revoked,
            "revoked_at": fmt_time(self.revoked_at),
            "reason": self.reason,
        }

    @classmethod
    def from_record(cls, rec: KeyRecord, name: str | None, email: str | None) -> TrustedKey:
        return cls(
            rec.key_id,
            rec.public_raw,
            name,
            email,
            rec.valid_from,
            rec.valid_to,
            rec.revoked,
            rec.revoked_at,
            rec.reason,
        )


def _split_comment(comment: str) -> tuple[str | None, str | None]:
    m = _COMMENT_RE.match(comment)
    if m:
        return (m.group("name") or None), m.group("email")
    return (comment.strip() or None), None


def keys_document(
    keys: Iterable[TrustedKey], owner: dict[str, str] | None = None
) -> dict[str, Any]:
    doc: dict[str, Any] = {"v": 1, "type": KEYS_TYPE}
    if owner:
        doc["owner"] = owner
    doc["keys"] = [k.to_json() for k in keys]
    return doc


def parse_keys_document(doc: object) -> list[TrustedKey]:
    if not isinstance(doc, dict) or doc.get("type") != KEYS_TYPE or doc.get("v") != 1:
        raise KeyStoreError(f"not a {KEYS_TYPE} v1 document")
    owner = doc.get("owner") or {}
    if not isinstance(owner, dict):
        raise KeyStoreError("owner must be an object")
    items = doc.get("keys")
    if not isinstance(items, list):
        raise KeyStoreError("keys must be a list")
    out: list[TrustedKey] = []
    for item in items:
        if not isinstance(item, dict) or item.get("alg", "ed25519") != "ed25519":
            raise KeyStoreError("unsupported key entry")
        raw, comment = parse_openssh_public(str(item.get("pubkey", "")))
        kid = key_id_for(raw)
        if item.get("key_id") not in (None, kid):
            raise KeyStoreError(
                f"key_id {item.get('key_id')!r} does not match its public key ({kid}); rejected"
            )
        c_name, c_email = _split_comment(comment)
        out.append(
            TrustedKey(
                key_id=kid,
                public_raw=raw,
                name=item.get("name") or owner.get("name") or c_name,
                email=item.get("email") or owner.get("email") or c_email,
                valid_from=parse_time(item.get("valid_from")),
                valid_to=parse_time(item.get("valid_to")),
                revoked=bool(item.get("revoked", False)),
                revoked_at=parse_time(item.get("revoked_at")),
                reason=item.get("reason"),
            )
        )
    return out


def parse_key_source(src: str | Path) -> list[TrustedKey]:
    """A `ssh-ed25519 ...` string, a .pub file, or a keys.json file."""
    text: str
    if isinstance(src, str) and src.lstrip().startswith("ssh-ed25519 "):
        text = src
    else:
        p = Path(src)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as e:
            raise KeyStoreError(f"cannot read key source {p}: {e}") from None
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            return parse_keys_document(json.loads(stripped))
        except ValueError as e:
            raise KeyStoreError(f"invalid keys.json: {e}") from None
    out = []
    for line in stripped.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        raw, comment = parse_openssh_public(line)
        name, email = _split_comment(comment)
        out.append(TrustedKey(key_id_for(raw), raw, name, email))
    if not out:
        raise KeyStoreError(f"no public keys found in {src}")
    return out


class TrustStore:
    def __init__(
        self,
        keys: Iterable[TrustedKey] = (),
        path: Path | None = None,
        owner: dict[str, str] | None = None,
    ) -> None:
        self._keys: dict[str, TrustedKey] = {k.key_id: k for k in keys}
        self.path = path
        self.owner = owner

    @classmethod
    def load(cls, path: Path | None = None) -> TrustStore:
        path = path or paths.trusted_keys_file()
        if not path.exists():
            return cls(path=path)
        paths.check_not_writable_by_others(path, "trust store")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise KeyStoreError(f"cannot read trust store {path}: {e}") from None
        owner = doc.get("owner") if isinstance(doc, dict) else None
        return cls(
            parse_keys_document(doc), path=path, owner=owner if isinstance(owner, dict) else None
        )

    @classmethod
    def from_pubkeys(cls, items: Iterable[str | Path]) -> TrustStore:
        keys: list[TrustedKey] = []
        for it in items:
            keys.extend(parse_key_source(it))
        return cls(keys)

    def get(self, key_id: str) -> TrustedKey | None:
        return self._keys.get(key_id)

    def add(self, key: TrustedKey, *, allow_downgrade: bool = False) -> list[str]:
        """Add or merge ``key``. Returns warnings.

        Security review M-2: a key that is revoked here stays revoked, and ``valid_to`` can only
        be narrowed, unless ``allow_downgrade`` is given. A stale keys.json or .pub can
        therefore never undo a revocation or a retirement.
        """
        old = self._keys.get(key.key_id)
        if old is None or allow_downgrade:
            self._keys[key.key_id] = key
            if old is not None and old.revoked and not key.revoked:
                return [f"{key.key_id}: revocation REMOVED (--allow-downgrade)"]
            return []
        warnings: list[str] = []
        merged = key
        if old.revoked and not key.revoked:
            warnings.append(f"{key.key_id} is revoked in your trust store; it stays revoked")
            merged = replace(merged, revoked=True, revoked_at=old.revoked_at, reason=old.reason)
        if old.valid_to is not None and (key.valid_to is None or key.valid_to > old.valid_to):
            warnings.append(
                f"{key.key_id} was retired on {old.valid_to:%Y-%m-%d}; keeping that date"
            )
            merged = replace(merged, valid_to=old.valid_to)
        if old.valid_from is not None and (
            merged.valid_from is None or merged.valid_from < old.valid_from
        ):
            merged = replace(merged, valid_from=old.valid_from)
        merged = replace(merged, name=key.name or old.name, email=key.email or old.email)
        self._keys[key.key_id] = merged
        return warnings

    def remove(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise KeyStoreError(f"{key_id} is not in the trust store")
        del self._keys[key_id]

    def rename(self, key_id: str, name: str | None) -> None:
        self._keys[key_id] = replace(self._keys[key_id], name=name)

    def keys(self) -> list[TrustedKey]:
        return list(self._keys.values())

    def save(self) -> None:
        path = self.path or paths.trusted_keys_file()
        paths.write_private(
            path, json.dumps(keys_document(self.keys(), self.owner), indent=2) + "\n"
        )

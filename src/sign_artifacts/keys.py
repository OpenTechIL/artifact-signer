"""Own-key storage: generation, rotation, revocation (ARCHITECTURE §2.3)."""

from __future__ import annotations

import base64
import builtins
import getpass
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import paths
from .errors import KeyPermissionError, KeyStoreError, PassphraseError
from .signer import Ed25519FileSigner, Signer

ENV_PASSPHRASE = "SIGN_ARTIFACTS_PASSPHRASE"  # noqa: S105 - env var name


def key_id_for(raw_pub: bytes) -> str:
    if len(raw_pub) != 32:
        raise KeyStoreError("Ed25519 public keys are 32 bytes")
    return "ed25519:" + hashlib.sha256(raw_pub).hexdigest()[:16]


def ssh_wire_blob(raw_pub: bytes) -> bytes:
    alg = b"ssh-ed25519"
    return struct.pack(">I", len(alg)) + alg + struct.pack(">I", len(raw_pub)) + raw_pub


def ssh_fingerprint(raw_pub: bytes) -> str:
    digest = hashlib.sha256(ssh_wire_blob(raw_pub)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def openssh_public_line(raw_pub: bytes, comment: str = "") -> str:
    line = "ssh-ed25519 " + base64.b64encode(ssh_wire_blob(raw_pub)).decode()
    return f"{line} {comment}".rstrip()


def parse_openssh_public(line: str) -> tuple[bytes, str]:
    """Parse an `ssh-ed25519 AAAA... comment` line -> (raw32, comment)."""
    parts = line.strip().split(None, 2)
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise KeyStoreError("expected an 'ssh-ed25519 AAAA...' public key line")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise KeyStoreError("invalid base64 in ssh public key") from None
    try:
        (n,) = struct.unpack(">I", blob[:4])
        alg = blob[4 : 4 + n]
        (m,) = struct.unpack(">I", blob[4 + n : 8 + n])
        raw = blob[8 + n : 8 + n + m]
    except struct.error:
        raise KeyStoreError("truncated ssh public key") from None
    if alg != b"ssh-ed25519" or m != 32 or len(raw) != 32 or 8 + n + m != len(blob):
        raise KeyStoreError("not a valid ssh-ed25519 public key")
    return raw, parts[2] if len(parts) > 2 else ""


def fmt_time(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s: object) -> datetime | None:
    if s is None:
        return None
    if not isinstance(s, str):
        raise KeyStoreError(f"bad timestamp {s!r}")
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise KeyStoreError(f"bad timestamp {s!r}") from None


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    public_raw: bytes
    valid_from: datetime
    valid_to: datetime | None = None
    revoked: bool = False
    revoked_at: datetime | None = None
    reason: str | None = None

    def openssh_public(self, comment: str = "") -> str:
        return openssh_public_line(self.public_raw, comment)

    @property
    def fingerprint(self) -> str:
        return ssh_fingerprint(self.public_raw)

    @property
    def status(self) -> str:
        if self.revoked:
            return "revoked"
        if self.valid_to is not None:
            return "retired"
        return "active"


class PassphraseSource:
    """file → $SIGN_ARTIFACTS_PASSPHRASE → keyring → getpass (TTY only)."""

    def __init__(self, passphrase_file: Path | None = None, allow_prompt: bool = True) -> None:
        self.passphrase_file = passphrase_file
        self.allow_prompt = allow_prompt

    def get(self, key_id: str) -> bytes | None:
        if self.passphrase_file is not None:
            check_key_permissions(self.passphrase_file, what="passphrase file")  # review L-4
            try:
                text = self.passphrase_file.read_text(encoding="utf-8")
            except OSError as e:
                raise PassphraseError(f"cannot read passphrase file: {e}") from None
            return text.splitlines()[0].encode() if text else b""
        env = os.environ.get(ENV_PASSPHRASE)
        if env is not None:
            return env.encode()
        try:
            import keyring

            pw = keyring.get_password("sign-artifacts", key_id)
            if pw is not None:
                return str(pw).encode()
        except Exception:  # noqa: S110 - keyring optional / no backend
            pass
        if self.allow_prompt and sys.stdin.isatty():
            return getpass.getpass(f"Passphrase for {key_id}: ").encode()
        return None


class KeyStore:
    def __init__(self, root: Path | None = None) -> None:
        self.root = root or paths.keys_dir()

    # --- state -----------------------------------------------------------------
    @property
    def _state_path(self) -> Path:
        return self.root / "state.json"

    def _load_state(self) -> dict[str, dict[str, Any]]:
        if not self._state_path.exists():
            return {}
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise KeyStoreError(f"cannot read {self._state_path}: {e}") from None
        if not isinstance(data, dict):
            raise KeyStoreError("state.json must be an object")
        return data

    def _save_state(self, state: dict[str, dict[str, Any]]) -> None:
        paths.write_private(self._state_path, json.dumps(state, indent=2, sort_keys=True) + "\n")

    def _file(self, key_id: str, ext: str) -> Path:
        return self.root / f"{key_id.split(':', 1)[-1]}.{ext}"

    # --- queries ---------------------------------------------------------------
    def list(self) -> list[KeyRecord]:
        recs = [self.get(k) for k in self._load_state()]
        return sorted(recs, key=lambda r: (r.valid_from, r.valid_to is None, r.key_id))

    def get(self, key_id: str) -> KeyRecord:
        st = self._load_state().get(key_id)
        if st is None:
            raise KeyStoreError(f"no such key {key_id}")
        pub = self._file(key_id, "pub")
        try:
            raw, _ = parse_openssh_public(pub.read_text(encoding="utf-8"))
        except OSError as e:
            raise KeyStoreError(f"cannot read {pub}: {e}") from None
        if key_id_for(raw) != key_id:
            raise KeyStoreError(f"{pub} does not match key id {key_id}")
        vf = parse_time(st.get("valid_from"))
        if vf is None:
            raise KeyStoreError(f"{key_id}: missing valid_from")
        return KeyRecord(
            key_id=key_id,
            public_raw=raw,
            valid_from=vf,
            valid_to=parse_time(st.get("valid_to")),
            revoked=bool(st.get("revoked", False)),
            revoked_at=parse_time(st.get("revoked_at")),
            reason=st.get("reason"),
        )

    # --- mutations -------------------------------------------------------------
    def _store(
        self, key: Ed25519PrivateKey, passphrase: bytes | None, comment: str, now: datetime
    ) -> KeyRecord:
        enc: serialization.KeySerializationEncryption
        enc = (
            serialization.BestAvailableEncryption(passphrase)
            if passphrase
            else serialization.NoEncryption()
        )
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc
        )
        raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        kid = key_id_for(raw)
        state = self._load_state()
        if kid in state:
            raise KeyStoreError(f"key {kid} already exists")
        paths.ensure_private_dir(self.root)
        kpath = self._file(kid, "key")
        fd = os.open(kpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        self._file(kid, "pub").write_text(
            openssh_public_line(raw, comment) + "\n", encoding="utf-8"
        )
        state[kid] = {
            "valid_from": fmt_time(now),
            "valid_to": None,
            "revoked": False,
            "revoked_at": None,
            "reason": None,
        }
        self._save_state(state)
        return self.get(kid)

    def generate(self, *, passphrase: bytes | None, comment: str, now: datetime) -> KeyRecord:
        return self._store(Ed25519PrivateKey.generate(), passphrase, comment, now)

    def retire(self, key_id: str, *, now: datetime, keep_private: bool = False) -> KeyRecord:
        """Retire a key (valid_to = now). Its public key and state are kept for verifying.

        Security review M-4: the retired private key is deleted unless ``keep_private``.
        Whoever steals a retired private key can back-date ``created`` and get VALID, so a
        retired key that is no longer needed should not stay on disk. Revoke it if it leaked.
        """
        state = self._load_state()
        if key_id not in state:
            raise KeyStoreError(f"no such key {key_id}")
        if state[key_id].get("valid_to") is None:
            state[key_id]["valid_to"] = fmt_time(now)
            self._save_state(state)
        if not keep_private:
            self.delete_private(key_id)
        return self.get(key_id)

    def has_private(self, key_id: str) -> bool:
        return self._file(key_id, "key").exists()

    def delete_private(self, key_id: str) -> bool:
        """Overwrite and delete the private key file (best effort). Returns True if deleted."""
        kpath = self._file(key_id, "key")
        if not kpath.exists():
            return False
        size = kpath.stat().st_size
        with open(kpath, "r+b") as f:
            f.write(os.urandom(size))
            f.flush()
            os.fsync(f.fileno())
        kpath.unlink()
        return True

    def rotate(
        self,
        old_key_id: str,
        *,
        passphrase: bytes | None,
        comment: str,
        now: datetime,
        keep_old_private: bool = False,
    ) -> tuple[KeyRecord, KeyRecord]:
        new = self.generate(passphrase=passphrase, comment=comment, now=now)
        old = self.retire(old_key_id, now=now, keep_private=keep_old_private)
        return old, new

    def revoke(self, key_id: str, *, reason: str, now: datetime) -> KeyRecord:
        state = self._load_state()
        if key_id not in state:
            raise KeyStoreError(f"no such key {key_id}")
        state[key_id].update(revoked=True, revoked_at=fmt_time(now), reason=reason)
        if state[key_id].get("valid_to") is None:
            state[key_id]["valid_to"] = fmt_time(now)
        self._save_state(state)
        return self.get(key_id)

    def import_private(
        self,
        path: Path,
        passphrase_source: PassphraseSource,
        *,
        comment: str,
        now: datetime,
        store_passphrase: bytes | None,
    ) -> KeyRecord:
        key = _load_private(path.read_bytes(), passphrase_source, str(path))
        return self._store(key, store_passphrase, comment, now)

    def load_signer(
        self,
        key_id: str,
        passphrase_source: PassphraseSource,
        warnings: builtins.list[str] | None = None,
    ) -> Signer:
        rec = self.get(key_id)
        if rec.revoked:
            raise KeyStoreError(f"key {key_id} is revoked; it cannot sign")
        if rec.valid_to is not None:
            raise KeyStoreError(f"key {key_id} is retired; use the active key")
        kpath = self._file(key_id, "key")
        check_key_permissions(kpath)
        key, encrypted = _load_private_ex(kpath.read_bytes(), passphrase_source, key_id)
        if not encrypted and warnings is not None:
            warnings.append(
                f"private key {key_id} is stored UNENCRYPTED; anyone who can read "
                f"{kpath} can sign as you (re-create it with a passphrase)"
            )
        signer = Ed25519FileSigner(key)
        if signer.key_id != key_id:
            raise KeyStoreError(f"{kpath} does not match key id {key_id}")
        return signer


def check_key_permissions(path: Path, what: str = "private key") -> None:
    if os.name != "posix":
        return
    try:
        st = path.stat()
    except OSError as e:
        raise KeyStoreError(f"cannot read {path}: {e}") from None
    if st.st_mode & 0o077:
        raise KeyPermissionError(
            f"Permissions {oct(st.st_mode & 0o777)} for '{path}' are too open. "
            f"It is required that your {what} files are NOT accessible by others. "
            f"Run: chmod 600 '{path}'"
        )
    if st.st_uid != os.getuid():
        raise KeyPermissionError(f"'{path}' is not owned by the current user")


def _load_private(data: bytes, source: PassphraseSource, label: str) -> Ed25519PrivateKey:
    return _load_private_ex(data, source, label)[0]


def _load_private_ex(
    data: bytes, source: PassphraseSource, label: str
) -> tuple[Ed25519PrivateKey, bool]:
    """→ (key, was_encrypted)."""
    encrypted = False
    try:
        key = serialization.load_ssh_private_key(data, password=None)
    except TypeError:
        encrypted = True
        pw = source.get(label)
        if pw is None:
            raise PassphraseError(
                f"{label} is encrypted; give --passphrase-file, set ${ENV_PASSPHRASE}, "
                "or run on a terminal"
            ) from None
        try:
            key = serialization.load_ssh_private_key(data, password=pw)
        except ValueError:
            raise PassphraseError(f"wrong passphrase for {label}") from None
    except ValueError as e:
        raise KeyStoreError(f"cannot load private key {label}: {e}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyStoreError("only Ed25519 keys are supported")
    return key, encrypted

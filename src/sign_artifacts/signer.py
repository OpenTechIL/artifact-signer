"""Signer protocol + file-backed Ed25519 signer (ARCHITECTURE §2.3)."""

from __future__ import annotations

from typing import NoReturn, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class Signer(Protocol):
    @property
    def key_id(self) -> str: ...

    @property
    def public_raw(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


class Ed25519FileSigner:
    """Wraps an Ed25519 private key. Never exposes key material in repr/str."""

    __slots__ = ("_key", "_key_id", "_pub")

    def __init__(self, key: Ed25519PrivateKey) -> None:
        from .keys import key_id_for

        self._key = key
        self._pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._key_id = key_id_for(self._pub)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_raw(self) -> bytes:
        return self._pub

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    def __repr__(self) -> str:
        return f"Ed25519FileSigner(key_id={self._key_id!r})"

    __str__ = __repr__

    def __reduce__(self) -> NoReturn:
        raise TypeError("signers cannot be pickled")

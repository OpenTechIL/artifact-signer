"""Exception hierarchy (ARCHITECTURE §2.7)."""

from __future__ import annotations


class SignArtifactsError(Exception):
    """Base class for all sign-artifacts errors."""


class ConfigError(SignArtifactsError):
    pass


class KeyStoreError(SignArtifactsError):
    pass


class KeyPermissionError(KeyStoreError):
    pass


class PassphraseError(KeyStoreError):
    pass


class UnsupportedInput(SignArtifactsError):
    pass


class MalformedSignature(SignArtifactsError):
    pass


class MultipleSignatures(SignArtifactsError):
    pass


class TamperError(SignArtifactsError):
    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


class SelfVerifyError(SignArtifactsError):
    """Internal bug: the produced output did not verify. Nothing is written."""

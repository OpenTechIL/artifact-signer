"""Format registry (ARCHITECTURE §2.6)."""

from __future__ import annotations

from pathlib import Path

from .base import Extracted, FormatHandler, SignContext, SignOptions

__all__ = ["REGISTRY", "Extracted", "FormatHandler", "Registry", "SignContext", "SignOptions"]

_MAGIC_ORDER = ("png", "jpeg", "webp", "pdf")


class Registry:
    def __init__(self) -> None:
        self._handlers: dict[str, FormatHandler] = {}

    def register(self, h: FormatHandler) -> None:
        self._handlers[h.format_id] = h

    def get(self, format_id: str) -> FormatHandler:
        return self._handlers[format_id]

    def all(self) -> list[FormatHandler]:
        return list(self._handlers.values())

    def detect(
        self, data: bytes, path: Path, warnings: list[str] | None = None
    ) -> FormatHandler | None:
        ext = path.suffix.lower()
        for fid in _MAGIC_ORDER:
            h = self._handlers.get(fid)
            if h is not None and h.detect(data, path):
                if warnings is not None and ext and ext not in h.extensions:
                    warnings.append(
                        f"{path.name}: content is {fid.upper()} but the extension is {ext}; "
                        f"treating it as {fid.upper()}"
                    )
                return h
        text = self._handlers.get("text")
        if text is not None and text.detect(data, path):
            return text
        return None


def _build() -> Registry:
    from .jpeg import JpegHandler
    from .pdf import PdfHandler
    from .png import PngHandler
    from .text import TextHandler
    from .webp import WebpHandler

    r = Registry()
    for h in (TextHandler(), PngHandler(), JpegHandler(), WebpHandler(), PdfHandler()):
        r.register(h)
    return r


REGISTRY: Registry = _build()

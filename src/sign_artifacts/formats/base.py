"""FormatHandler protocol and per-sign context (ARCHITECTURE §2.6)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Literal, Protocol

from ..config import ImageConfig, PdfConfig
from ..notice import Identity, RenderedNotice

if TYPE_CHECKING:
    from ..statement import Statement


@dataclass(frozen=True)
class SignOptions:
    include_phone: bool = False
    license: str | None = None
    tdm: bool | None = None  # None = use config notice.tdm_reservation
    watermark: Literal["corner", "tiled", "none"] | None = None  # None = use config
    keep_exif: bool = False
    detached: bool = False
    sidecar_only: bool = False
    # Set AUTOMATICALLY by the pipeline when the input already carries a signature (FR-15):
    # strip it and do not re-apply the visible notice.
    resign: bool = False
    log: bool = True  # append to the signing log (FR-17); --no-log
    jpeg_quality: int | None = None


@dataclass
class SignContext:
    identity: Identity
    notice: RenderedNotice
    key_id: str
    created: datetime
    options: SignOptions
    image: ImageConfig
    pdf: PdfConfig
    source_name: str
    warnings: list[str] = field(default_factory=list)

    @property
    def created_str(self) -> str:
        from ..statement import fmt_created

        return fmt_created(self.created)


@dataclass(frozen=True)
class Extracted:
    token: str
    span: tuple[int, int] | None
    armor_fields: dict[str, str] = field(default_factory=dict)


class FormatHandler(Protocol):
    format_id: ClassVar[str]
    canon_id: ClassVar[str]
    extensions: ClassVar[frozenset[str]]
    embeds_signature: ClassVar[bool]

    def detect(self, data: bytes, path: Path) -> bool: ...
    def check_supported(self, data: bytes, path: Path) -> None: ...
    def apply_notice(self, data: bytes, ctx: SignContext, path: Path) -> bytes: ...
    def apply_metadata(self, data: bytes, ctx: SignContext, path: Path) -> bytes: ...
    def signed_content(
        self, data: bytes, ext: Extracted | None, st: Statement | None, path: Path
    ) -> bytes: ...
    def embed_signature(self, data: bytes, token: str, ctx: SignContext, path: Path) -> bytes: ...
    def extract_signature(self, data: bytes, path: Path) -> Extracted | None: ...
    def strip_signature(self, data: bytes, path: Path) -> bytes: ...
    def read_metadata(self, data: bytes, path: Path) -> dict[str, object]: ...

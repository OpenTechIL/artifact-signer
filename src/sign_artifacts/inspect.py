"""inspect: show notice, metadata and the decoded statement without verifying (§4)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import armor
from .errors import SignArtifactsError
from .formats import REGISTRY
from .formats.sidecar import sidecar_path
from .statement import Statement, decode_token
from .textsafe import escape
from .trust import TrustStore


@dataclass
class InspectReport:
    path: Path
    format: str | None
    metadata: dict[str, Any] = field(default_factory=dict)
    container: str | None = None
    statement: dict[str, Any] | None = None
    token_size: int | None = None
    statement_size: int | None = None
    key_trusted: bool | None = None
    errors: list[str] = field(default_factory=list)
    note: str = "inspect does not verify anything; run `sign-artifacts verify` to check"

    def to_json(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "format": self.format,
            "metadata": self.metadata,
            "container": self.container,
            "statement": self.statement,
            "token_size": self.token_size,
            "statement_size": self.statement_size,
            "key_trusted": self.key_trusted,
            "errors": self.errors,
            "note": self.note,
        }

    def render(self) -> str:
        """Human view. All file-derived strings are escaped (H-1); nothing here is verified."""
        e = escape
        lines = [
            f"File:      {e(str(self.path))}",
            f"Format:    {self.format or 'unknown (binary)'}",
            f"Container: {self.container or 'none'}",
        ]
        if self.statement:
            st = self.statement
            signer = st.get("signer", {})
            lines += [
                f"Signer:    {e(str(signer.get('name')))} <{e(str(signer.get('email')))}>"
                + (f" | {e(signer['phone'])}" if signer.get("phone") else "")
                + "  (claimed)",
                f"Notice:    {e(str(st.get('notice')))}",
                f"License:   {e(str(st.get('license')))}"
                + (f" ({e(st['license_url'])})" if st.get("license_url") else ""),
                f"Key-Id:    {e(str(st.get('key_id')))}"
                + (
                    "  (in your trust store)" if self.key_trusted else "  (NOT in your trust store)"
                ),
                f"Created:   {e(str(st.get('created')))} (claimed by signer)",
                f"Canon:     {e(str(st.get('canon')))}  hash={e(str(st.get('content_hash')))}",
                f"Sizes:     token={self.token_size} statement={self.statement_size}",
            ]
        if self.metadata:
            lines.append("Metadata:")
            dumped = json.dumps(self.metadata, indent=2, ensure_ascii=False)
            lines += ["  " + e(x) for x in dumped.splitlines()]
        lines += [f"Error:     {e(x)}" for x in self.errors]
        lines.append(self.note)
        return "\n".join(lines)


def inspect_file(path: Path, *, trust: TrustStore | None = None) -> InspectReport:
    data = path.read_bytes()
    h = REGISTRY.detect(data, path)
    rep = InspectReport(path=path, format=h.format_id if h else None)
    token: str | None = None
    if h is not None:
        try:
            rep.metadata = h.read_metadata(data, path)
        except SignArtifactsError as e:
            rep.errors.append(f"metadata: {e}")
        if h.embeds_signature:
            try:
                ext = h.extract_signature(data, path)
                if ext is not None:
                    token, rep.container = ext.token, "embedded"
            except SignArtifactsError as e:
                rep.errors.append(f"signature container: {e}")
    sc = sidecar_path(path)
    if token is None and sc.exists():
        try:
            token, _ = armor.parse_sidecar(sc.read_bytes())
            rep.container = "sidecar"
        except SignArtifactsError as e:
            rep.errors.append(f"sidecar: {e}")
    if token is not None:
        rep.token_size = len(token)
        try:
            raw, _sig = decode_token(token)
            rep.statement_size = len(raw)
            st = Statement.parse(raw)
            rep.statement = st.to_dict()
            store = trust if trust is not None else TrustStore.load()
            rep.key_trusted = store.get(st.key_id) is not None
        except SignArtifactsError as e:
            rep.errors.append(f"statement: {e}")
    return rep

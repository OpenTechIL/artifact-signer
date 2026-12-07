"""Append-only local signing log (ARCHITECTURE §3.9, FR-17)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import paths

LOG_NAME = "signing-log.jsonl"


def log_path() -> Path:
    return paths.config_dir() / LOG_NAME


def append(entry: dict[str, Any], path: Path | None = None) -> Path:
    """Append one JSON line. The file is only ever opened in append mode (never rewritten)."""
    path = path or log_path()
    paths.ensure_private_dir(path.parent)
    line = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
    return path


def make_entry(
    *,
    input_path: Path,
    output: Path | None,
    sidecar: Path | None,
    fmt: str,
    canon: str,
    content_hash: str,
    key_id: str,
    license_id: str,
    created: str,
    token_sha256: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    ts = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "ts": ts,
        "input": str(input_path.resolve()),
        "output": str(output.resolve()) if output else None,
        "sidecar": str(sidecar.resolve()) if sidecar else None,
        "format": fmt,
        "canon": canon,
        "content_hash": content_hash,
        "key_id": key_id,
        "license": license_id,
        "created": created,
        "token_sha256": token_sha256,
    }

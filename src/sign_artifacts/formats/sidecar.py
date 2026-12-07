"""Detached .sig sidecars (canon detached/v1, ARCHITECTURE §3.8)."""

from __future__ import annotations

from pathlib import Path

DETACHED_CANON = "detached/v1"


def sidecar_path(path: Path) -> Path:
    return path.with_name(path.name + ".sig")

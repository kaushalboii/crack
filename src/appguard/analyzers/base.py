"""Analyzer protocol and shared file-reading helpers."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Protocol

from appguard.models import Finding, ProjectProfile, ScanUnit

MAX_ANALYZABLE_BYTES = 1_000_000  # Skip minified/binary blobs > 1 MB


class Analyzer(Protocol):
    """Common interface for all AppGuard analyzers."""

    name: str

    def analyze(self, profile: ProjectProfile, unit: ScanUnit, files: List[Path]) -> List[Finding]:
        ...


def read_text_safely(path: Path) -> Optional[List[str]]:
    """Read a UTF-8 text file safely, skipping binary or oversized files."""
    try:
        if path.stat().st_size > MAX_ANALYZABLE_BYTES:
            return None
        raw = path.read_bytes()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return None

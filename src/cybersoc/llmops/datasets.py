"""Dataset fingerprinting (week 7).

An accuracy figure means nothing without the exact data it was measured on. The
evaluation set is a plain ``.jsonl`` file that anyone can edit between two runs,
so every run records a SHA-256 of the file it used.

The rule enforced here: **datasets are never copied into Git twice**. The file
stays where it is (``data/`` is git-ignored, ``results/`` holds the small seeds);
the manifest carries identity — path, hash, size, line count.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[3]

_TEXT_SUFFIXES = {".jsonl", ".json", ".md", ".txt", ".csv", ".yaml", ".yml"}


@dataclass(frozen=True)
class FileFingerprint:
    """Identity of one dataset file."""

    path: str
    sha256: str
    bytes: int
    lines: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "lines": self.lines,
        }


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def fingerprint_file(path: str | Path, root: str | Path | None = None) -> FileFingerprint:
    """Hash one file.

    Args:
        path: File to fingerprint.
        root: Directory the recorded path is made relative to (defaults to the
            repository root, so a manifest never leaks a machine layout).

    Raises:
        FileNotFoundError: the file does not exist.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"dataset not found: {file_path}")
    root_path = Path(root) if root is not None else PROJECT_ROOT

    digest = hashlib.sha256()
    size = 0
    with file_path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
            size += len(block)

    lines: int | None = None
    if file_path.suffix.lower() in _TEXT_SUFFIXES:
        with file_path.open("rb") as handle:
            lines = sum(1 for _ in handle)

    return FileFingerprint(
        path=_relative(file_path, root_path),
        sha256=digest.hexdigest(),
        bytes=size,
        lines=lines,
    )


def build_manifest(
    paths: list[str | Path],
    root: str | Path | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Fingerprint several files into one manifest.

    Args:
        paths: Files making up the evaluation material.
        root: Directory used for relative paths.
        generated_at: ISO timestamp override (tests); defaults to now (UTC).

    Returns:
        ``{"generated_at", "files": [...], "total_bytes", "total_lines"}``.
    """
    files = [fingerprint_file(path, root) for path in paths]
    return {
        "generated_at": generated_at
        or datetime.now(UTC).replace(microsecond=0).isoformat(),
        "files": [item.to_dict() for item in files],
        "total_bytes": sum(item.bytes for item in files),
        "total_lines": sum(item.lines or 0 for item in files),
    }


def manifest_digest(manifest: dict[str, Any]) -> str:
    """Combined SHA-256 of a manifest, used as a dataset *version* id.

    Concatenating the per-file hashes in manifest order makes the version stable
    under a re-run and different as soon as one byte of one file changes.
    """
    joined = "".join(item["sha256"] for item in manifest.get("files", []))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()

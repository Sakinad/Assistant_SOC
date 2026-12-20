"""SHA-256 fingerprints of downloaded corpora (week 7 hardening).

The collector writes a manifest next to the raw files: for every official
download (ATT&CK, CWE, KEV), the digest of the bytes actually stored. It answers
two questions that were previously unanswerable:

* "is this file the one we downloaded?" — compare the file with its recorded
  digest (``verify_manifest``), which detects silent alteration on disk;
* "did the file change between two collections?" — compare the manifest of two
  runs, which detects a source that mutated upstream.

The digest does not prove authenticity (only a signature would, and MITRE does
not publish one); it proves *integrity relative to the first observation*.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MANIFEST_NAME = "SHA256SUMS.json"


class IntegrityError(RuntimeError):
    """Raised when a download does not match an expected digest."""


@dataclass(frozen=True)
class Entry:
    source: str
    file: str
    sha256: str
    bytes: int
    url: str | None
    fetched_at: str


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_path(directory: Path) -> Path:
    return directory / MANIFEST_NAME


def load_manifest(directory: Path) -> dict[str, Any]:
    path = manifest_path(directory)
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def record_download(
    directory: Path,
    *,
    source: str,
    filename: str,
    url: str | None = None,
    path: Path | None = None,
    payload: bytes | None = None,
    expected: str | None = None,
) -> Entry:
    """Fingerprint a download and write it into the manifest.

    Args:
        directory: where the raw files live (the manifest sits beside them).
        source: logical source name (``attack``, ``cwe``, ``kev``, ``cti``).
        filename: stored file name.
        url: origin of the download, kept for traceability.
        path: file on disk; used when the payload is already written.
        payload: bytes in memory; used when the caller has just downloaded.
        expected: digest pinned by the caller. A mismatch raises
            :class:`IntegrityError` — that is the only case where ingestion
            refuses to continue.
    """
    if path is None and payload is None:
        raise ValueError("provide either path= or payload=")

    digest = sha256_bytes(payload) if payload is not None else sha256_file(path)
    size = len(payload) if payload is not None else path.stat().st_size

    if expected and digest != expected.strip().lower():
        raise IntegrityError(
            f"{source}/{filename}: expected {expected}, got {digest}"
        )

    entry = Entry(
        source=source,
        file=filename,
        sha256=digest,
        bytes=size,
        url=url,
        fetched_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )

    directory.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(directory)
    manifest[f"{source}/{filename}"] = asdict(entry)
    manifest_path(directory).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return entry


def verify_manifest(directory: Path, source: str | None = None) -> list[dict[str, Any]]:
    """Compare every recorded file with its digest.

    Returns one row per entry: ``status`` is ``ok``, ``missing`` (file gone) or
    ``altered`` (bytes differ). Entries are never removed automatically.
    """
    rows: list[dict[str, Any]] = []
    for key, entry in sorted(load_manifest(directory).items()):
        if source and entry.get("source") != source:
            continue
        path = directory / str(entry["source"]) / str(entry["file"])
        row = {"key": key, "path": str(path), "expected": entry["sha256"]}
        if not path.exists():
            row["status"] = "missing"
        else:
            actual = sha256_file(path)
            row["actual"] = actual
            row["status"] = "ok" if actual == entry["sha256"] else "altered"
        rows.append(row)
    return rows

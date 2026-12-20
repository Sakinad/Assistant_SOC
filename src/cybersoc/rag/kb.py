"""Knowledge-base pipeline (week 2): download -> normalise -> chunk -> JSONL.

The output layout matches what ``cybersoc.rag.ingest`` already consumes:

    data/raw/<source>/<file>                 downloaded corpus, untouched
    data/processed/documents.jsonl           one normalised document per line
    data/processed/chunks.jsonl              one chunk per line (id, text, metadata)
    results/week2_collection_stats.json      counts, sizes and provenance

Nothing here writes outside ``data/`` and ``results/``.
"""

from __future__ import annotations

import json
import shutil
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cybersoc.config import PROJECT_ROOT, Settings, get_settings
from cybersoc.rag.chunking import Chunk, chunks_from_records
from cybersoc.rag.integrity import record_download
from cybersoc.rag.sources.attack import normalize_attack
from cybersoc.rag.sources.cti import normalize_cti
from cybersoc.rag.sources.cwe import normalize_cwe
from cybersoc.rag.sources.kev import normalize_kev

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

RESULTS_DIR = PROJECT_ROOT / "results"


@dataclass(frozen=True)
class SourceSpec:
    """A downloadable knowledge-base source."""

    name: str
    filename: str
    normalizer: Callable[[Path], list[dict[str, Any]]]
    url: str | None = None


SOURCES: dict[str, SourceSpec] = {
    "attack": SourceSpec("attack", "enterprise-attack.json", normalize_attack, ATTACK_URL),
    "cwe": SourceSpec("cwe", "cwec_latest.xml.zip", normalize_cwe, CWE_URL),
    "kev": SourceSpec("kev", "known_exploited_vulnerabilities.json", normalize_kev, KEV_URL),
    "cti": SourceSpec("cti", "cti", normalize_cti, None),  # local reports only
}


def download(url: str, destination: Path, *, force: bool = False, timeout: int = 180) -> Path:
    """Download ``url`` to ``destination`` (cached unless ``force``)."""
    if destination.exists() and not force and destination.stat().st_size > 0:
        return destination

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".part")
    request = urllib.request.Request(
        url, headers={"User-Agent": "cybersoc-kb/0.1 (master project)"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        with temporary.open("wb") as handle:
            shutil.copyfileobj(response, handle)
    temporary.replace(destination)
    return destination


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            count += 1
    return count


def _chunk_row(chunk: Chunk) -> dict[str, Any]:
    return {"chunk_id": chunk.chunk_id, "text": chunk.text, "metadata": chunk.metadata}


def load_chunks(path: str | Path) -> list[Chunk]:
    """Reload chunks written by :func:`collect` (used by the index build)."""
    chunks: list[Chunk] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            chunks.append(
                Chunk(
                    chunk_id=row["chunk_id"],
                    text=row["text"],
                    metadata=dict(row.get("metadata") or {}),
                )
            )
    return chunks


def load_documents(path: str | Path) -> list[dict[str, Any]]:
    """Reload normalised documents written by :func:`collect`."""
    documents: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                documents.append(json.loads(line))
    return documents


def collect(
    settings: Settings | None = None,
    *,
    sources: Sequence[str] | None = None,
    force: bool = False,
    limit: int | None = None,
    cti_dir: Path | None = None,
) -> dict[str, Any]:
    """Run the full collection pipeline and return a summary dictionary."""
    settings = settings or get_settings()
    settings.ensure_dirs()

    raw_dir = settings.data_dir / "raw"
    processed_dir = settings.data_dir / "processed"
    selected = list(sources or SOURCES.keys())

    unknown = [name for name in selected if name not in SOURCES]
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)} (expected {list(SOURCES)})")

    all_documents: list[dict[str, Any]] = []
    all_chunks: list[Chunk] = []
    per_source: dict[str, dict[str, Any]] = {}
    downloads: dict[str, dict[str, Any]] = {}

    for name in selected:
        spec = SOURCES[name]
        if spec.url is None:
            directory = Path(cti_dir) if cti_dir else raw_dir / name
            if not directory.exists():
                per_source[name] = {
                    "documents": 0,
                    "chunks": 0,
                    "note": f"no local reports in {directory}",
                }
                continue
            payload = directory
        else:
            destination = raw_dir / name / spec.filename
            payload = download(spec.url, destination, force=force)
            fingerprint = record_download(
                raw_dir,
                source=name,
                filename=spec.filename,
                url=spec.url,
                path=payload,
            )
            downloads[name] = {
                "url": spec.url,
                "bytes": payload.stat().st_size,
                "sha256": fingerprint.sha256,
            }

        documents = spec.normalizer(payload)
        if limit is not None:
            documents = documents[:limit]

        chunks = chunks_from_records(
            documents,
            chunk_size=settings.chunk_size,
            overlap=settings.chunk_overlap,
        )
        merged = [*documents]
        all_documents.extend(merged)
        all_chunks.extend(chunks)
        per_source[name] = {
            "documents": len(documents),
            "chunks": len(chunks),
            "chars": sum(len(doc["text"]) for doc in documents),
        }

    documents_path = processed_dir / "documents.jsonl"
    chunks_path = processed_dir / "chunks.jsonl"
    _write_jsonl(documents_path, all_documents)
    _write_jsonl(chunks_path, (_chunk_row(chunk) for chunk in all_chunks))

    summary: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "chunk_size": settings.chunk_size,
        "chunk_overlap": settings.chunk_overlap,
        "documents": len(all_documents),
        "chunks": len(all_chunks),
        "chars": sum(len(chunk.text) for chunk in all_chunks),
        "sources": per_source,
        "downloads": downloads,
        "outputs": {
            "documents": str(documents_path.relative_to(PROJECT_ROOT)),
            "chunks": str(chunks_path.relative_to(PROJECT_ROOT)),
        },
    }
    return summary


def write_stats(summary: dict[str, Any], filename: str = "week2_collection_stats.json") -> Path:
    """Persist a collection summary under ``results/``."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    path = RESULTS_DIR / filename
    path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path

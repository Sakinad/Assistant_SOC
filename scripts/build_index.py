"""Week 3 — build the vector index of the knowledge base.

    python scripts/build_index.py --rebuild
    python scripts/build_index.py --batch-size 64
    python scripts/build_index.py --hash          # offline smoke test, no model

Reads ``data/processed/chunks.jsonl`` (produced by ``collect_kb.py``) and writes
the persistent Chroma collection configured in ``.env``. The run summary goes to
``results/week3_index_stats.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cybersoc.config import PROJECT_ROOT, get_settings  # noqa: E402
from cybersoc.rag.embeddings import (  # noqa: E402
    DeterministicHashEmbedder,
    SentenceTransformerEmbedder,
)
from cybersoc.rag.kb import RESULTS_DIR, load_chunks  # noqa: E402
from cybersoc.rag.vectorstore import VectorStore  # noqa: E402


def _cuda_available() -> bool:
    try:
        import torch
    except ImportError:  # pragma: no cover
        return False
    return torch.cuda.is_available()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Index the chunked knowledge base.")
    parser.add_argument("--chunks", type=Path, default=None, help="chunks.jsonl path")
    parser.add_argument("--rebuild", action="store_true", help="drop the collection first")
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--limit", type=int, default=None, help="index only the first N chunks")
    parser.add_argument("--hash", action="store_true", help="offline hash embedder (no model)")
    parser.add_argument(
        "--device",
        default=None,
        help="embedding device: cpu, cuda or auto (default: EMBEDDING_DEVICE)",
    )
    parser.add_argument("--no-stats", action="store_true")
    args = parser.parse_args(argv)

    settings = get_settings()
    settings.ensure_dirs()
    chunks_path = args.chunks or (settings.data_dir / "processed" / "chunks.jsonl")
    if not chunks_path.exists():
        parser.error(f"{chunks_path} not found — run scripts/collect_kb.py first")

    chunks = load_chunks(chunks_path)
    if args.limit:
        chunks = chunks[: args.limit]
    if not chunks:
        parser.error(f"{chunks_path} is empty")

    batch_size = args.batch_size or settings.embedding_batch_size
    if args.hash:
        embedder = DeterministicHashEmbedder(dimension=settings.embedding_dim)
        model_name = "deterministic-hash (offline)"
    else:
        device = args.device or settings.embedding_device
        if device == "auto":
            device = "cuda" if _cuda_available() else "cpu"
        print(f"embedding device={device}")
        embedder = SentenceTransformerEmbedder(
            settings.embedding_model,
            device=device,
            batch_size=batch_size,
            dimension=settings.embedding_dim,
        )
        model_name = settings.embedding_model

    store = VectorStore(
        path=settings.chroma_path,
        collection=settings.chroma_collection,
        embedder=embedder,
        batch_size=batch_size,
    )
    if args.rebuild:
        store.reset()

    started = time.perf_counter()
    store.add_chunks(chunks)
    elapsed = time.perf_counter() - started

    total = store.count()
    summary = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "collection": settings.chroma_collection,
        "index_path": str(Path(settings.chroma_path).relative_to(PROJECT_ROOT)),
        "embedding_model": model_name,
        "embedding_dim": settings.embedding_dim,
        "batch_size": batch_size,
        "chunks_submitted": len(chunks),
        "vectors_in_index": total,
        "build_seconds": round(elapsed, 1),
        "chunks_per_second": round(len(chunks) / elapsed, 1) if elapsed else None,
        "chunk_size": settings.chunk_size,
        "chunk_overlap": settings.chunk_overlap,
    }

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if not args.no_stats:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        path = RESULTS_DIR / "week3_index_stats.json"
        path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\nstats written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

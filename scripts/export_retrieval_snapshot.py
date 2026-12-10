"""Freeze the retrieval stage of the week 5 comparison into a JSON snapshot.

Why: retrieval is CPU work (Chroma + Neo4j) and takes seconds, while generation
is the expensive part. Freezing the passages lets the four configurations be
replayed on a free Colab GPU without rebuilding the index or running Neo4j, on
exactly the same evidence.

    python scripts/export_retrieval_snapshot.py

Output: ``results/week5_retrieval_snapshot.json``
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export the frozen retrieval snapshot.")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--out", default="results/week5_retrieval_snapshot.json")
    args = parser.parse_args(argv)

    from neo4j import GraphDatabase

    from cybersoc.config import get_settings
    from cybersoc.rag.embeddings import SentenceTransformerEmbedder
    from cybersoc.rag.graph import GraphRetriever, HybridRAG
    from cybersoc.rag.pipeline import StubLLM, VectorRAG
    from cybersoc.rag.probes import PROBES, resolve_cve_probe
    from cybersoc.rag.vectorstore import VectorStore

    settings = get_settings()
    embedder = SentenceTransformerEmbedder(
        settings.embedding_model,
        device="cpu",
        batch_size=settings.embedding_batch_size,
        dimension=settings.embedding_dim,
    )
    store = VectorStore(
        path=settings.chroma_path,
        collection=settings.chroma_collection,
        embedder=embedder,
    )
    if store.count() == 0:
        parser.error("index vide — lancer scripts/build_index.py --rebuild")

    vector = VectorRAG(store, StubLLM(), embedder=embedder, top_k=args.top_k)
    driver = GraphDatabase.driver(
        os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        auth=(
            os.environ.get("NEO4J_USER", "neo4j"),
            os.environ.get("NEO4J_PASSWORD", "neo4j"),
        ),
    )
    graph = GraphRetriever(driver)
    hybrid = HybridRAG(vector, graph, max_sources=8)

    probes = list(PROBES)
    cve_probe = resolve_cve_probe(driver)
    if cve_probe:
        probes.insert(-1, cve_probe)

    payload: dict[str, object] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "embedding_model": settings.embedding_model,
        "index_size": store.count(),
        "top_k": args.top_k,
        "probes": [],
    }

    entries: list[dict[str, object]] = []
    for probe in probes:
        question = str(probe["question"])
        entries.append(
            {
                **probe,
                "vector_sources": [asdict(s) for s in vector.retrieve(question)],
                "graph_sources": [asdict(s) for s in graph.retrieve(question)],
                "hybrid_sources": [asdict(s) for s in hybrid.retrieve(question)],
            }
        )
        print(f"{probe['id']} ok", flush=True)

    payload["probes"] = entries
    driver.close()

    out = PROJECT_ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"instantané : {out} ({len(entries)} sondes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

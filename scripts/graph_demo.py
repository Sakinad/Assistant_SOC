"""Week 5 — compare vector-only and hybrid (graph + vector) retrieval.

    python scripts/graph_demo.py                     # retrieval comparison only
    python scripts/graph_demo.py --answer            # also generate cited answers
    python scripts/graph_demo.py --answer --stub     # wiring check, no model

Neo4j connection comes from the environment (``NEO4J_URI``, ``NEO4J_USER``,
``NEO4J_PASSWORD``), defaulting to ``bolt://localhost:7687``.

Results go to ``results/week5_graph_rag_tests.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PROJECT_ROOT / "results"

# Fixed probes: each one carries an identifier the graph can answer exactly.
PROBES: list[dict[str, object]] = [
    {
        "id": "g01",
        "question": "Which tactic does T1059.001 belong to, and which groups use it?",
        "expected": "T1059.001",
        "rationale": "le graphe apporte tactique, sous-techniques et acteurs en un seul saut",
    },
    {
        "id": "g02",
        "question": "Quelles sont les conséquences de CWE-89 ?",
        "expected": "CWE-89",
        "rationale": "identifiant explicite -> lookup exact",
    },
    {
        "id": "g03",
        "question": "How do adversaries move laterally over remote desktop sessions?",
        "expected": "T1021.001",
        "rationale": "aucun identifiant : le vectoriel doit prendre le relais",
    },
    {
        "id": "g04",
        "question": "What is the impact of CWE-79?",
        "expected": "CWE-79",
        "rationale": "identifiant explicite",
    },
]


def rank_of(sources, expected: str) -> int | None:
    """Rank of the expected id, exact match, or family match for sub-techniques."""
    family = expected.split(".")[0]
    for position, source in enumerate(sources, start=1):
        if source.source_id == expected:
            return position
    for position, source in enumerate(sources, start=1):
        if str(source.source_id).split(".")[0] == family:
            return position
    return None


def dynamic_cve_probe(driver) -> dict[str, object] | None:
    """Pick one CVE actually present in the graph, so the probe cannot be fake."""
    try:
        with driver.session() as session:
            record = session.run(
                "MATCH (v:Vulnerability) RETURN v.cve_id AS id LIMIT 1"
            ).single()
    except Exception:
        return None
    if not record or not record["id"]:
        return None
    cve = record["id"]
    return {
        "id": "g05",
        "question": f"What is {cve}?",
        "expected": cve,
        "rationale": "CVE réellement présente dans le graphe importé",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Graph-RAG retrieval comparison.")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--answer", action="store_true", help="generate cited answers")
    parser.add_argument("--stub", action="store_true", help="stub LLM, no weights")
    parser.add_argument("--model", default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--dtype", default="float16", choices=["float32", "float16", "bfloat16"])
    parser.add_argument("--max-new-tokens", type=int, default=90)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    from neo4j import GraphDatabase

    from cybersoc.config import get_settings
    from cybersoc.rag.embeddings import SentenceTransformerEmbedder
    from cybersoc.rag.graph import GraphRetriever, HybridRAG
    from cybersoc.rag.pipeline import StubLLM, TransformersLLM, VectorRAG, resolve_device
    from cybersoc.rag.vectorstore import VectorStore

    settings = get_settings()
    device = resolve_device(args.device)

    embedder = SentenceTransformerEmbedder(
        settings.embedding_model,
        device="cpu",  # retrieval embeddings stay cheap on CPU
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

    llm = (
        StubLLM()
        if args.stub
        else TransformersLLM(
            args.model or settings.slm_model_id, dtype=args.dtype, device=device
        )
    )
    vector = VectorRAG(store, llm, embedder=embedder, top_k=args.top_k)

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
    extra = dynamic_cve_probe(driver)
    if extra:
        probes.append(extra)

    print(f"index={store.count()} vecteurs | device={device} | sondes={len(probes)}")

    results: list[dict[str, object]] = []
    for probe in probes:
        question = str(probe["question"])
        expected = str(probe["expected"])

        started = time.perf_counter()
        vector_sources = vector.retrieve(question)
        hybrid_sources = hybrid.retrieve(question)
        elapsed = (time.perf_counter() - started) * 1000

        vector_rank = rank_of(vector_sources, expected)
        hybrid_rank = rank_of(hybrid_sources, expected)
        rescued = vector_rank is None and hybrid_rank is not None

        entry: dict[str, object] = {
            **probe,
            "vector_rank": vector_rank,
            "hybrid_rank": hybrid_rank,
            "rescued_by_graph": rescued,
            "graph_sources": sum(
                1 for source in hybrid_sources if source.source_type.startswith("kg_")
            ),
            "hybrid_ids": [source.source_id for source in hybrid_sources],
            "retrieval_ms": round(elapsed, 1),
        }

        if args.answer:
            generated = hybrid.answer(question, max_new_tokens=args.max_new_tokens)
            entry["answer"] = generated.answer
            entry["status"] = generated.status
            entry["cited"] = generated.cited
            entry["latency_ms"] = generated.latency_ms

        results.append(entry)
        flag = "GRAPH" if rescued else ("OK" if hybrid_rank == 1 else "MISS")
        print(
            f"{flag:5s} {probe['id']} vector_rank={vector_rank} "
            f"hybrid_rank={hybrid_rank} kg_sources={entry['graph_sources']} "
            f"{elapsed:.0f} ms"
        )

    responded = [item for item in results if item["hybrid_rank"] is not None]
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "probes": len(results),
        "vector_hit": sum(1 for item in results if item["vector_rank"] is not None),
        "hybrid_hit": len(responded),
        "rescued_by_graph": sum(1 for item in results if item["rescued_by_graph"]),
        "vector_top1": sum(1 for item in results if item["vector_rank"] == 1),
        "hybrid_top1": sum(1 for item in results if item["hybrid_rank"] == 1),
        "top_k": args.top_k,
        "model": llm.name,
    }

    out = PROJECT_ROOT / (args.out or "results/week5_graph_rag_tests.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps({"summary": summary, "results": results}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    driver.close()

    print(
        f"\nvector hit@{args.top_k}={summary['vector_hit']}/{summary['probes']} "
        f"(top1={summary['vector_top1']}) | "
        f"hybride={summary['hybrid_hit']}/{summary['probes']} "
        f"(top1={summary['hybrid_top1']}) | "
        f"récupérés par le graphe={summary['rescued_by_graph']}"
    )
    print(f"résultats : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

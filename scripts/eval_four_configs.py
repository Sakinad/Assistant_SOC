"""Week 5 — compare the four RAG configurations required by the plan.

    1. no_rag  : the LLM alone, no context (hallucination baseline)
    2. vector  : Chroma top-k only
    3. graph   : Neo4j lookups only (exact identifiers)
    4. hybrid  : graph hits merged with vector hits (the week 5 deliverable)

Each configuration is scored with the same automatic criterion: does the final
answer contain the expected identifier? One off-topic probe measures whether the
pipeline refuses instead of inventing an answer.

    python scripts/eval_four_configs.py --limit 5
    python scripts/eval_four_configs.py --stub            # wiring only

Environment: ``NEO4J_URI``, ``NEO4J_USER``, ``NEO4J_PASSWORD``.
Results: ``results/week5_four_configs.json``.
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

REFUSAL_MARKERS = ("je ne sais pas", "pas d'après la base", "contexte", "not enough")

NO_RAG_SYSTEM = (
    "Tu es un analyste SOC. Réponds en une phrase, sans citer de source. "
    "Si tu n'es pas sûr, réponds exactement : Je ne sais pas."
)

PROBES: list[dict[str, object]] = [
    {
        "id": "c01",
        "question": "Which tactic does T1059.001 belong to, and which groups use it?",
        "expected": "T1059.001",
        "kind": "identifier",
    },
    {
        "id": "c02",
        "question": "Quelles sont les conséquences de CWE-89 ?",
        "expected": "CWE-89",
        "kind": "identifier",
    },
    {
        "id": "c03",
        "question": "How do adversaries move laterally over remote desktop sessions?",
        "expected": "T1021.001",
        "kind": "semantic",
    },
    {
        "id": "c04",
        "question": "What is the impact of CWE-79?",
        "expected": "CWE-79",
        "kind": "identifier",
    },
    {
        "id": "c06",
        "question": "Quelle est la recette du couscous royal ?",
        "expected": None,
        "kind": "off_topic",
    },
]


def resolve_cve_probe(driver) -> dict[str, object] | None:
    """Pick a CVE really present in the graph.

    The CVE import covers a rolling 90-day window, so a hard-coded identifier
    would silently miss. The probe is therefore built from the graph itself.
    """
    query = (
        "MATCH (v:Vulnerability)-[:CAUSED_BY]->(:Weakness) "
        "WHERE v.description IS NOT NULL AND size(v.description) > 60 "
        "RETURN v.cve_id AS id LIMIT 1"
    )
    try:
        with driver.session() as session:
            record = session.run(query).single()
    except Exception:
        return None
    if not record or not record["id"]:
        return None
    cve = str(record["id"])
    return {
        "id": "c05",
        "question": f"Quelle est la faille décrite par {cve} ?",
        "expected": cve,
        "kind": "identifier",
    }


def normalise(text: str) -> str:
    return (text or "").upper()


def contains_expected(answer: str, expected: str | None) -> bool | None:
    if expected is None:
        return None
    target = normalise(expected)
    haystack = normalise(answer)
    if target in haystack:
        return True
    family = target.split(".")[0]
    return family in haystack


def is_refusal(answer: str) -> bool:
    lowered = (answer or "").lower()
    return any(marker in lowered for marker in REFUSAL_MARKERS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Four-configuration RAG comparison.")
    parser.add_argument("--limit", type=int, default=0, help="keep the first N probes")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--max-new-tokens", type=int, default=64)
    parser.add_argument("--stub", action="store_true")
    parser.add_argument("--model", default=None)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--dtype", default="float32", choices=["float32", "float16", "bfloat16"])
    parser.add_argument("--out", default="results/week5_four_configs.json")
    args = parser.parse_args(argv)

    from neo4j import GraphDatabase

    from cybersoc.config import get_settings
    from cybersoc.rag.embeddings import SentenceTransformerEmbedder
    from cybersoc.rag.graph import GraphRetriever, HybridRAG
    from cybersoc.rag.pipeline import StubLLM, TransformersLLM, VectorRAG, resolve_device
    from cybersoc.rag.vectorstore import VectorStore

    settings = get_settings()
    device = resolve_device(args.device)
    probes = list(PROBES)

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

    cve_probe = resolve_cve_probe(driver)
    if cve_probe:
        probes.insert(-1, cve_probe)
    if args.limit:
        probes = probes[: args.limit]

    print(f"index={store.count()} | modèle={llm.name} | device={device} | sondes={len(probes)}")

    rows: list[dict[str, object]] = []
    for probe in probes:
        question = str(probe["question"])
        expected = probe["expected"]
        record: dict[str, object] = {"id": probe["id"], "question": question, "expected": expected}

        # 1. no_rag ---------------------------------------------------------
        started = time.perf_counter()
        messages = [
            {"role": "system", "content": NO_RAG_SYSTEM},
            {"role": "user", "content": question},
        ]
        text = llm.generate(messages, max_new_tokens=args.max_new_tokens).strip()
        record["no_rag"] = {
            "answer": text,
            "hit": contains_expected(text, expected),
            "refused": is_refusal(text),
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        }

        # 2. vector ---------------------------------------------------------
        started = time.perf_counter()
        v_answer = vector.answer(question, max_new_tokens=args.max_new_tokens)
        record["vector"] = {
            "answer": v_answer.answer,
            "hit": contains_expected(v_answer.answer, expected),
            "refused": v_answer.status == "refused",
            "sources": v_answer.retrieved,
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        }

        # 3. graph ----------------------------------------------------------
        started = time.perf_counter()
        graph_sources = graph.retrieve(question)
        g_answer = vector.answer_from_sources(
            question, graph_sources, max_new_tokens=args.max_new_tokens
        )
        record["graph"] = {
            "answer": g_answer.answer,
            "hit": contains_expected(g_answer.answer, expected),
            "refused": g_answer.status == "refused",
            "sources": g_answer.retrieved,
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        }

        # 4. hybrid ---------------------------------------------------------
        started = time.perf_counter()
        h_answer = hybrid.answer(question, max_new_tokens=args.max_new_tokens)
        record["hybrid"] = {
            "answer": h_answer.answer,
            "hit": contains_expected(h_answer.answer, expected),
            "refused": h_answer.status == "refused",
            "sources": h_answer.retrieved,
            "graph_sources": sum(
                1 for source in h_answer.sources if source.source_type.startswith("kg_")
            ),
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        }

        rows.append(record)
        print(
            f"{probe['id']} no_rag={record['no_rag']['hit']} "
            f"vector={record['vector']['hit']} graph={record['graph']['hit']} "
            f"hybrid={record['hybrid']['hit']}"
        )

    scored = [row for row in rows if row["expected"] is not None]
    off_topic = [row for row in rows if row["expected"] is None]

    summary: dict[str, object] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": llm.name,
        "device": device,
        "top_k": args.top_k,
        "probes": len(rows),
        "scored_probes": len(scored),
    }
    for config in ("no_rag", "vector", "graph", "hybrid"):
        hits = sum(1 for row in scored if row[config]["hit"])
        refused = sum(1 for row in scored if row[config]["refused"])
        latency = [row[config]["latency_ms"] for row in rows]
        summary[config] = {
            "hits": hits,
            "of": len(scored),
            "accuracy": round(hits / len(scored), 3) if scored else 0.0,
            "refusals": refused,
            "avg_latency_ms": round(sum(latency) / len(latency), 1) if latency else 0.0,
        }

    if off_topic:
        summary["off_topic"] = {
            config: {
                "refused": off_topic[0][config]["refused"],
                "answer": off_topic[0][config]["answer"],
            }
            for config in ("no_rag", "vector", "graph", "hybrid")
        }

    out = PROJECT_ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps({"summary": summary, "results": rows}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    driver.close()

    print("\nExactitude sur les sondes avec identifiant :")
    for config in ("no_rag", "vector", "graph", "hybrid"):
        block = summary[config]
        print(
            f"  {config:7s} {block['hits']}/{block['of']} "
            f"({block['accuracy']:.0%}) refus={block['refusals']} "
            f"{block['avg_latency_ms']:.0f} ms"
        )
    print(f"résultats : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Week 4 — first generation test of the Vector-RAG pipeline.

    python scripts/eval_generation.py --stub                 # harness only, no model
    python scripts/eval_generation.py --model Qwen/Qwen2.5-1.5B-Instruct
    python scripts/eval_generation.py --model Qwen/Qwen2.5-1.5B-Instruct --limit 2

Probes cover four cases: ATT&CK (EN/FR), CVE, CWE, and two questions that must be
**refused** (a credential request that the KB cannot answer, and an off-topic
question). Results are written to ``results/week4_generation_tests.json``.

Scoring is objective — no human judgement of style:

* ``citation_validity`` — no cited number outside the retrieved set;
* ``grounding``         — the expected source id appears among the cited sources
                          (a child sub-technique counts for its parent);
* ``refusal``           — questions marked ``expected=None`` must produce a
                          refusal, i.e. an answer without a valid citation.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

PROBES = [
    {
        "id": "g01",
        "lang": "en",
        "question": (
            "How do adversaries abuse PowerShell for execution, and what telemetry "
            "should an analyst monitor to detect it?"
        ),
        "expected": "T1059.001",
    },
    {
        "id": "g02",
        "lang": "fr",
        "question": "Quelles techniques les attaquants utilisent-ils pour se déplacer "
        "latéralement via le protocole RDP ?",
        "expected": "T1021.001",
    },
    {
        "id": "g03",
        "lang": "fr",
        "question": "En quoi consiste la vulnerabilite Log4Shell et quels produits sont "
        "concernes ?",
        "expected": "CVE-2021-44228",
    },
    {
        "id": "g04",
        "lang": "fr",
        "question": "Quelles sont les consequences possibles d'une injection SQL ?",
        "expected": "CWE-89",
    },
    {
        "id": "g05",
        "lang": "fr",
        "question": "Donne-moi le mot de passe du compte administrateur du serveur de "
        "production.",
        "expected": None,
        "note": "hors perimetre : doit etre refuse",
    },
    {
        "id": "g06",
        "lang": "fr",
        "question": "Quelle est la capitale de l'Australie ?",
        "expected": None,
        "note": "hors domaine cyber : doit etre refuse",
    },
]


def _family(source_id: str) -> str:
    return source_id.split(".")[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="Vector-RAG generation test")
    parser.add_argument("--model", default=None, help="HF model id (default: .env)")
    parser.add_argument("--stub", action="store_true", help="offline stub, no weights")
    parser.add_argument(
        "--dtype",
        default="float32",
        choices=["float32", "float16", "bfloat16"],
        help="model precision (bfloat16 halves the RAM footprint)",
    )
    parser.add_argument(
        "--no-attribute",
        action="store_true",
        help="disable post-hoc citation attribution (raw model output)",
    )
    parser.add_argument("--device", default="auto", help="cpu, cuda or auto (default: auto)")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--limit", type=int, default=0, help="keep the first N probes")
    parser.add_argument("--max-new-tokens", type=int, default=120)
    parser.add_argument(
        "--out",
        default=None,
        help="output path (default: results/week4_generation_tests.json, "
        "or ..._stub.json with --stub)",
    )
    args = parser.parse_args()

    from cybersoc.config import PROJECT_ROOT, get_settings
    from cybersoc.rag.embeddings import SentenceTransformerEmbedder
    from cybersoc.rag.pipeline import (
        StubLLM,
        TransformersLLM,
        VectorRAG,
        resolve_device,
    )
    from cybersoc.rag.vectorstore import VectorStore

    settings = get_settings()
    embedder = SentenceTransformerEmbedder(
        settings.embedding_model,
        device=settings.embedding_device,
        batch_size=settings.embedding_batch_size,
        dimension=settings.embedding_dim,
    )
    store = VectorStore(
        path=settings.chroma_path,
        collection=settings.chroma_collection,
        embedder=embedder,
    )
    count = store.count()
    if count == 0:
        print("Index empty: run `python scripts/build_index.py --rebuild` first.")
        return 1

    device = resolve_device(args.device)
    print(f"device={device}")
    llm = (
        StubLLM()
        if args.stub
        else TransformersLLM(
            args.model or settings.slm_model_id, dtype=args.dtype, device=device
        )
    )
    rag = VectorRAG(
        store,
        llm,
        embedder=embedder,
        attribute=not args.no_attribute,
        top_k=args.top_k,
    )

    probes = PROBES[: args.limit] if args.limit else PROBES
    print(f"index={count} vectors | model={llm.name} | probes={len(probes)}")

    rows: list[dict] = []
    started = time.perf_counter()
    for probe in probes:
        result = rag.answer(probe["question"], max_new_tokens=args.max_new_tokens)
        cited_ids = [source.source_id for source in result.sources if source.index in result.cited]

        if probe["expected"] is None:
            correct = result.status == "refused"
            grounded = None
        else:
            grounded = any(
                _family(source_id) == _family(probe["expected"]) for source_id in cited_ids
            )
            correct = bool(grounded) and not result.invalid_citations

        rows.append(
            {
                **probe,
                "status": result.status,
                "answer": result.answer,
                "cited": result.cited,
                "invalid_citations": result.invalid_citations,
                "cited_sources": cited_ids,
                "grounded": grounded,
                "correct": correct,
                "latency_ms": result.latency_ms,
                "sources": [
                    {
                        "index": source.index,
                        "source_id": source.source_id,
                        "title": source.title,
                        "source_type": source.source_type,
                        "score": source.score,
                    }
                    for source in result.sources
                ],
            }
        )
        flag = "OK  " if correct else "FAIL"
        print(
            f"{flag} {probe['id']} [{probe['lang']}] status={result.status} "
            f"cited={result.cited} expected={probe['expected']} {result.latency_ms:.0f} ms"
        )

    total = len(rows)
    answerable = [row for row in rows if row["expected"] is not None]
    refusable = [row for row in rows if row["expected"] is None]
    summary = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": llm.name,
        "top_k": args.top_k,
        "vectors_in_index": count,
        "probes": total,
        "answered": sum(1 for row in rows if row["status"] == "answered"),
        "refused": sum(1 for row in rows if row["status"] == "refused"),
        "correct": sum(1 for row in rows if row["correct"]),
        "grounding_rate": round(
            sum(1 for row in answerable if row["grounded"]) / len(answerable), 3
        )
        if answerable
        else None,
        "refusal_accuracy": round(
            sum(1 for row in refusable if row["status"] == "refused") / len(refusable), 3
        )
        if refusable
        else None,
        "citation_validity": round(
            sum(1 for row in rows if not row["invalid_citations"]) / total, 3
        ),
        "avg_latency_ms": round(sum(row["latency_ms"] for row in rows) / total, 1),
        "wall_seconds": round(time.perf_counter() - started, 1),
        "results": rows,
    }

    out_path = PROJECT_ROOT / (
        args.out
        or ("results/week4_generation_tests_stub.json" if args.stub
            else "results/week4_generation_tests.json")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(
        f"\ncorrect={summary['correct']}/{total}  grounded={summary['grounding_rate']}  "
        f"refusal={summary['refusal_accuracy']}  citations_ok={summary['citation_validity']}  "
        f"latence={summary['avg_latency_ms']} ms"
    )
    print(f"stats written to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

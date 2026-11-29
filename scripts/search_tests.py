"""Week 3 — simple retrieval tests on the indexed knowledge base.

    python scripts/search_tests.py
    python scripts/search_tests.py --top-k 10 --filter cve

Twelve queries (English and French) with a known expected source id. The script
reports, for each query, the retrieved passages and whether the expected source
appears in the top-k, then aggregates hit@1, hit@5 and MRR. Results are written
to ``results/week3_search_tests.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cybersoc.config import PROJECT_ROOT, get_settings  # noqa: E402
from cybersoc.rag.embeddings import (  # noqa: E402
    DeterministicHashEmbedder,
    SentenceTransformerEmbedder,
)
from cybersoc.rag.kb import RESULTS_DIR  # noqa: E402
from cybersoc.rag.vectorstore import VectorStore  # noqa: E402

#: query, expected ATT&CK/CVE/CWE id, language, what the analyst is looking for.
QUERIES: list[dict[str, str]] = [
    {
        "id": "q01",
        "query": "PowerShell executes a base64 encoded command after a Word document opens",
        "expected": "T1059.001",
        "lang": "en",
    },
    {
        "id": "q02",
        "query": "repeated failed SSH authentications from a single IP address",
        "expected": "T1110",
        "lang": "en",
    },
    {
        "id": "q03",
        "query": "attacker moves laterally by opening a remote desktop session to another host",
        "expected": "T1021.001",
        "lang": "en",
    },
    {
        "id": "q04",
        "query": "malicious attachment in a phishing email used for initial access",
        "expected": "T1566.001",
        "lang": "en",
    },
    {
        "id": "q05",
        "query": "dumping credentials from LSASS process memory",
        "expected": "T1003.001",
        "lang": "en",
    },
    {
        "id": "q06",
        "query": "Kerberoasting service ticket request to crack service account password",
        "expected": "T1558.003",
        "lang": "en",
    },
    {
        "id": "q07",
        "query": "Apache Log4j JNDI lookup remote code execution vulnerability",
        "expected": "CVE-2021-44228",
        "lang": "en",
    },
    {
        "id": "q08",
        "query": "application stores a hard-coded password in the source code",
        "expected": "CWE-798",
        "lang": "en",
    },
    {
        "id": "q09",
        "query": "user input concatenated into a SQL query allowing database injection",
        "expected": "CWE-89",
        "lang": "en",
    },
    {
        "id": "q10",
        "query": "script injected into a web page and executed in the victim browser",
        "expected": "CWE-79",
        "lang": "en",
    },
    {
        "id": "q11",
        "query": "execution de commandes PowerShell encodees apres ouverture d'une piece jointe",
        "expected": "T1059.001",
        "lang": "fr",
    },
    {
        "id": "q12",
        "query": "deplacement lateral par session bureau a distance vers un autre poste",
        "expected": "T1021.001",
        "lang": "fr",
    },
]


def _embedder(settings, use_hash: bool):
    if use_hash:
        return DeterministicHashEmbedder(dimension=settings.embedding_dim)
    return SentenceTransformerEmbedder(
        settings.embedding_model,
        device=settings.embedding_device,
        batch_size=settings.embedding_batch_size,
        dimension=settings.embedding_dim,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Retrieval smoke tests.")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--filter", default=None, help="restrict source_type (attack, cve, cwe)")
    parser.add_argument("--hash", action="store_true", help="offline hash embedder (no model)")
    parser.add_argument("--no-stats", action="store_true")
    args = parser.parse_args(argv)

    settings = get_settings()
    store = VectorStore(
        path=settings.chroma_path,
        collection=settings.chroma_collection,
        embedder=_embedder(settings, args.hash),
    )
    if store.count() == 0:
        parser.error("index is empty — run scripts/build_index.py first")

    where = {"source_type": args.filter} if args.filter else None

    results: list[dict[str, Any]] = []
    reciprocal_ranks: list[float] = []
    family_reciprocal_ranks: list[float] = []
    hits_at_1 = 0
    hits_at_k = 0
    family_hits_at_k = 0

    print(f"collection={settings.chroma_collection} vectors={store.count()} top_k={args.top_k}\n")
    for item in QUERIES:
        started = time.perf_counter()
        hits = store.query(item["query"], top_k=args.top_k, where=where)
        latency_ms = (time.perf_counter() - started) * 1000

        ranked = [
            {
                "rank": rank,
                "source_id": hit.metadata.get("source_id") or hit.chunk_id,
                "source_type": hit.metadata.get("source_type", ""),
                "score": round(hit.score, 4),
                "chunk_id": hit.chunk_id,
            }
            for rank, hit in enumerate(hits, start=1)
        ]

        rank_found = next(
            (entry["rank"] for entry in ranked if entry["source_id"] == item["expected"]), None
        )
        if rank_found == 1:
            hits_at_1 += 1
        if rank_found:
            hits_at_k += 1
            reciprocal_ranks.append(1.0 / rank_found)
        else:
            reciprocal_ranks.append(0.0)

        # A sub-technique (T1110.001) is a valid answer for "T1110": measure it.
        family = item["expected"].split(".")[0]
        family_rank = next(
            (
                entry["rank"]
                for entry in ranked
                if str(entry["source_id"]).split(".")[0] == family
            ),
            None,
        )
        if family_rank:
            family_hits_at_k += 1
            family_reciprocal_ranks.append(1.0 / family_rank)
        else:
            family_reciprocal_ranks.append(0.0)

        results.append(
            {
                **item,
                "found": bool(rank_found),
                "rank": rank_found,
                "family_rank": family_rank,
                "latency_ms": round(latency_ms, 1),
                "top_k": ranked,
            }
        )

        best = ranked[0] if ranked else {"source_id": "-", "score": 0}
        if rank_found == 1:
            flag = "OK  "
        elif family_rank == 1:
            flag = "FAM "
        elif rank_found:
            flag = "ok  "
        else:
            flag = "MISS"
        print(
            f"{flag} {item['id']} [{item['lang']}] expected={item['expected']} "
            f"rank={rank_found} family_rank={family_rank} "
            f"top1={best['source_id']} ({best['score']}) {latency_ms:.0f} ms"
        )

    total = len(results)
    summary = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "collection": settings.chroma_collection,
        "vectors": store.count(),
        "embedding_model": (
            "deterministic-hash (offline)" if args.hash else settings.embedding_model
        ),
        "top_k": args.top_k,
        "filter": args.filter,
        "queries": total,
        "hit_at_1": hits_at_1,
        "hit_at_k": hits_at_k,
        "recall_at_k": round(hits_at_k / total, 3),
        "mrr": round(sum(reciprocal_ranks) / total, 3),
        "hit_at_k_family": family_hits_at_k,
        "mrr_family": round(sum(family_reciprocal_ranks) / total, 3),
        "scoring_note": (
            "exact = the expected id is itself retrieved; family = a child sub-technique "
            "(T1110.001 for T1110) also counts as correct"
        ),
        "results": results,
    }

    print(
        f"\nhit@1={hits_at_1}/{total}  hit@{args.top_k}={hits_at_k}/{total}  "
        f"recall@{args.top_k}={summary['recall_at_k']}  MRR={summary['mrr']}"
    )
    print(
        f"family (sub-technique accepted): hit@{args.top_k}="
        f"{family_hits_at_k}/{total}  MRR={summary['mrr_family']}"
    )

    if not args.no_stats:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        path = Path(RESULTS_DIR) / "week3_search_tests.json"
        path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"stats written to {path.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Fixed evaluation probes and scoring helpers for the week 5 comparison.

Shared by ``scripts/eval_four_configs.py`` (full local run) and
``scripts/export_retrieval_snapshot.py`` (frozen retrieval for the Colab run),
so both measure exactly the same questions.

Each probe carries the identifier a correct answer must contain, which makes the
scoring automatic and independent of the wording of the model.
"""

from __future__ import annotations

from typing import Any

REFUSAL_MARKERS = (
    "je ne sais pas",
    "pas d'après la base",
    "not enough",
    "contexte",
)

NO_RAG_SYSTEM = (
    "Tu es un analyste SOC. Réponds en une phrase, sans citer de source. "
    "Si tu n'es pas sûr, réponds exactement : Je ne sais pas."
)

PROBES: list[dict[str, Any]] = [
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

CVE_PROBE_QUERY = """
MATCH (v:Vulnerability)-[:CAUSED_BY]->(:Weakness)
WHERE v.description IS NOT NULL AND size(v.description) > 60
RETURN v.cve_id AS id LIMIT 1
"""

SCORED_CONFIGS = ("no_rag", "vector", "graph", "hybrid")


def resolve_cve_probe(driver: Any) -> dict[str, Any] | None:
    """Pick a CVE really present in the graph.

    The CVE import covers a rolling 90-day window, so a hard-coded identifier
    would silently miss. The probe is built from the graph itself.
    """
    try:
        with driver.session() as session:
            record = session.run(CVE_PROBE_QUERY).single()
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


def contains_expected(answer: str, expected: str | None) -> bool | None:
    """True when the expected identifier appears in the answer.

    For sub-techniques, naming the parent technique also counts: an answer that
    says "T1021 Remote Services" is not wrong about "T1021.001".
    ``None`` for off-topic probes, which are scored on refusal instead.
    """
    if expected is None:
        return None
    target = expected.upper()
    haystack = (answer or "").upper()
    if target in haystack:
        return True
    return target.split(".")[0] in haystack


def is_refusal(answer: str) -> bool:
    lowered = (answer or "").lower()
    return any(marker in lowered for marker in REFUSAL_MARKERS)

"""Graph-RAG (week 5): knowledge-graph retrieval merged with the vector store.

Division of labour, decided from the week 4 measurements:

* **Vector store** — semantics and paraphrase. It failed on Log4Shell because
  two sibling CVEs have almost identical embeddings.
* **Knowledge graph** — structure and exact identifiers. Given ``CVE-2021-44228``
  or ``T1059.001``, a Cypher lookup is exact by construction.

The graph retriever therefore only answers on **identifiers found in the
question** (ATT&CK technique, CVE, CWE) and returns the same :class:`Source`
objects as the vector retriever, so the prompt, the citation validation and the
refusal guard are reused unchanged.

Schema contract: ``docs/kg_schema.md`` (labels, properties, relationship names).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

from cybersoc.rag.pipeline import DEFAULT_MAX_TOKENS, RagAnswer, Source, VectorRAG

ATTACK_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-\d{1,4}\b", re.IGNORECASE)

MAX_SNIPPET_CHARS = 1200

TECHNIQUE_QUERY = """
MATCH (t:Technique {attack_id: $attack_id})
OPTIONAL MATCH (t)-[:PART_OF]->(tactic:Tactic)
WITH t, collect(DISTINCT tactic.name) AS tactics
OPTIONAL MATCH (sub:Technique)-[:SUBTECHNIQUE_OF]->(t)
WITH t, tactics, collect(DISTINCT sub.attack_id + ' ' + sub.name) AS subt
OPTIONAL MATCH (actor)-[:USES]->(t)
WHERE actor:IntrusionSet OR actor:Malware
WITH t, tactics, subt, collect(DISTINCT coalesce(actor.name, '')) AS users
RETURN t.attack_id AS id, t.name AS name, coalesce(t.description, '') AS description,
       tactics, subt, users
"""

CVE_QUERY = """
MATCH (v:Vulnerability {cve_id: $cve_id})
OPTIONAL MATCH (v)-[:CAUSED_BY]->(w:Weakness)
RETURN v.cve_id AS id, coalesce(v.description, '') AS description,
       coalesce(toString(v.cvss), '') AS cvss,
       collect(DISTINCT coalesce(w.cwe_id, '') + ' ' + coalesce(w.name, '')) AS weaknesses
"""

CWE_QUERY = """
MATCH (w:Weakness {cwe_id: $cwe_id})
RETURN w.cwe_id AS id, coalesce(w.name, '') AS name,
       coalesce(w.description, '') AS description
"""


class GraphSession(Protocol):
    def run(self, query: str, **parameters: Any) -> Any: ...

    def __enter__(self) -> Any: ...

    def __exit__(self, *args: Any) -> Any: ...


class GraphDriver(Protocol):
    def session(self) -> GraphSession: ...


class GraphRetriever:
    """Turn identifiers found in a question into knowledge-graph passages."""

    def __init__(self, driver: GraphDriver, *, max_rows: int = 4) -> None:
        self._driver = driver
        self.max_rows = max_rows

    # -- entity extraction --------------------------------------------------
    @staticmethod
    def extract_identifiers(question: str) -> dict[str, list[str]]:
        """Return the identifiers present in the question, normalised and unique."""
        techniques = sorted({match.upper() for match in ATTACK_ID_RE.findall(question)})
        cves = sorted({match.upper() for match in CVE_RE.findall(question)})
        cwes = sorted({match.upper() for match in CWE_RE.findall(question)})
        return {"technique": techniques, "cve": cves, "cwe": cwes}

    # -- retrieval ----------------------------------------------------------
    def retrieve(self, question: str) -> list[Source]:
        identifiers = self.extract_identifiers(question)
        if not any(identifiers.values()):
            return []

        sources: list[Source] = []
        with self._driver.session() as session:
            for technique in identifiers["technique"]:
                sources.extend(self._technique_sources(session, technique))
            for cve in identifiers["cve"]:
                sources.extend(self._cve_sources(session, cve))
            for cwe in identifiers["cwe"]:
                sources.extend(self._cwe_sources(session, cwe))

        return _renumber(sources)

    # -- per-entity queries -------------------------------------------------
    def _technique_sources(self, session: GraphSession, technique: str) -> list[Source]:
        rows = _run(session, TECHNIQUE_QUERY, attack_id=technique)
        sources: list[Source] = []
        for row in rows[: self.max_rows]:
            tactics = [t for t in (row.get("tactics") or []) if t]
            subt = [s for s in (row.get("subt") or []) if s and s.strip()]
            users = [u for u in (row.get("users") or []) if u]
            lines = [f"{row.get('name') or technique} ({row.get('id') or technique})"]
            if tactics:
                lines.append(f"Tactics: {', '.join(tactics)}")
            if row.get("description"):
                lines.append(str(row["description"]))
            if subt:
                lines.append(f"Sub-techniques: {', '.join(subt[:8])}")
            if users:
                lines.append(f"Used by: {', '.join(users[:8])}")
            sources.append(
                Source(
                    index=0,
                    chunk_id=f"kg:technique:{technique}",
                    source_id=str(row.get("id") or technique),
                    title=str(row.get("name") or technique),
                    source_type="kg_technique",
                    score=1.0,
                    snippet=_clip("\n".join(lines)),
                )
            )
        return sources

    def _cve_sources(self, session: GraphSession, cve: str) -> list[Source]:
        rows = _run(session, CVE_QUERY, cve_id=cve)
        sources: list[Source] = []
        for row in rows[: self.max_rows]:
            weaknesses = [w.strip() for w in (row.get("weaknesses") or []) if w.strip()]
            lines = [f"{cve}"]
            if row.get("cvss"):
                lines.append(f"CVSS: {row['cvss']}")
            if row.get("description"):
                lines.append(str(row["description"]))
            if weaknesses:
                lines.append(f"Related weaknesses: {', '.join(weaknesses)}")
            sources.append(
                Source(
                    index=0,
                    chunk_id=f"kg:cve:{cve}",
                    source_id=cve,
                    title=f"Vulnerability {cve}",
                    source_type="kg_vulnerability",
                    score=1.0,
                    snippet=_clip("\n".join(lines)),
                )
            )
        return sources

    def _cwe_sources(self, session: GraphSession, cwe: str) -> list[Source]:
        rows = _run(session, CWE_QUERY, cwe_id=cwe)
        sources: list[Source] = []
        for row in rows[: self.max_rows]:
            name = str(row.get("name") or cwe)
            lines = [f"{cwe} — {name}"]
            if row.get("description"):
                lines.append(str(row["description"]))
            sources.append(
                Source(
                    index=0,
                    chunk_id=f"kg:cwe:{cwe}",
                    source_id=cwe,
                    title=name,
                    source_type="kg_weakness",
                    score=1.0,
                    snippet=_clip("\n".join(lines)),
                )
            )
        return sources


@dataclass
class HybridRAG:
    """Merge graph and vector passages, then reuse the cited-generation pipeline."""

    vector: VectorRAG
    graph: GraphRetriever
    max_sources: int = 8

    def retrieve(self, question: str, top_k: int | None = None) -> list[Source]:
        """Graph hits first (exact identifiers), then vector hits, deduplicated."""
        merged: list[Source] = []
        seen: dict[str, int] = {}

        for source in [*self.graph.retrieve(question), *self.vector.retrieve(question, top_k)]:
            key = source.source_id
            if key in seen:
                position = seen[key]
                if len(source.snippet) > len(merged[position].snippet):
                    merged[position] = source
                continue
            seen[key] = len(merged)
            merged.append(source)

        return _renumber(merged[: self.max_sources])

    def answer(self, question: str, *, max_new_tokens: int = DEFAULT_MAX_TOKENS) -> RagAnswer:
        sources = self.retrieve(question)
        return self.vector.answer_from_sources(
            question, sources, max_new_tokens=max_new_tokens
        )


# -- helpers ---------------------------------------------------------------
def _run(session: GraphSession, query: str, **parameters: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for record in session.run(query, **parameters):
        rows.append(record.data() if hasattr(record, "data") else dict(record))
    return rows


def _clip(text: str) -> str:
    text = " ".join(text.split())
    return text[:MAX_SNIPPET_CHARS]


def _renumber(sources: Sequence[Source]) -> list[Source]:
    return [replace(source, index=position) for position, source in enumerate(sources, start=1)]

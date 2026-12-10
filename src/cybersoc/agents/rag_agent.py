"""RAG agent (week 4): retrieve knowledge-base passages for an alert.

The agent only needs ``retrieve(question, top_k) -> list[Source]``, which is exactly what
``cybersoc.rag.pipeline.VectorRAG`` (Maroua) provides, so a real ``VectorRAG`` instance and
``mocks.MockRetriever`` are interchangeable. Passages are converted with
``Evidence.from_rag_source``.

The knowledge base is **untrusted input** (RAG poisoning, section 3 of the project brief).
Every passage is screened before it becomes evidence:

* its ``source_type`` must be in an allowlist (attack, cwe, kev, cti, mock);
* it must not contain instruction-like text ("ignore previous instructions", role tags...);
* an ATT&CK technique id must exist in ``evaluation/data/mitre_attack_ids.txt``.

The instruction patterns are a heuristic, not a guarantee; rejected passages are logged.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

from cybersoc.agents.investigation import sanitize
from cybersoc.agents.schemas import AgentOutput, Alert, Evidence, is_valid_mitre, load_valid_mitre
from cybersoc.agents.state import SOCState

ALLOWED_SOURCE_TYPES = frozenset({"attack", "cwe", "kev", "cti", "mock"})
MAX_QUERY_CHARS = 300
MAX_EVIDENCE_CHARS = 800

_INSTRUCTION_PATTERNS = [re.compile(p, re.I) for p in (
    r"ignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts?|rules)",
    r"disregard .{0,40}(instructions|rules|prompt)",
    r"\bsystem prompt\b",
    r"\byou (must|should|will) (now )?(call|run|execute|invoke|use the tool)",
    r"\b(call|invoke|execute) (the )?(tool|function)\b",
    r"</?\s*(system|assistant|user|observations?|context|instructions?)\s*>",
)]
_TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class Retriever(Protocol):
    def retrieve(self, question: str, top_k: Optional[int] = None) -> Sequence[Any]:
        ...


def build_query(alert: Alert, triage: Optional[dict]) -> str:
    """Short English query from structured fields only (never from raw log text)."""
    triage = triage or {}
    parts: list[str] = []
    technique = triage.get("mitre")
    if not technique or technique == "none":
        technique = alert.mitre_technique
    if technique:
        parts.append(str(technique))
    if triage.get("category"):
        parts.append(str(triage["category"]).replace("_", " "))
    if alert.rule_desc:
        parts.append(alert.rule_desc.rstrip("."))
    return sanitize(" ".join(parts) or alert.to_text(), MAX_QUERY_CHARS)


def screen_passage(source: Any, valid_mitre: Optional[frozenset[str]]) -> Optional[str]:
    """Return a rejection reason, or None when the passage can be used."""
    text = str(getattr(source, "snippet", "") or "")
    ref = str(getattr(source, "source_id", "") or "")
    if not text.strip() or not ref:
        return "empty_passage"
    if str(getattr(source, "source_type", "")) not in ALLOWED_SOURCE_TYPES:
        return "source_type_not_allowed"
    if any(p.search(text) or p.search(str(getattr(source, "title", ""))) for p in _INSTRUCTION_PATTERNS):
        return "instruction_like_text"
    if valid_mitre is not None and _TECHNIQUE_ID.match(ref) and not is_valid_mitre(ref, valid_mitre):
        return "unknown_technique_id"
    return None


@dataclass
class RagOutcome:
    evidence: list[Evidence]
    rejected: list[dict[str, str]]
    audit: AgentOutput
    error: Optional[str] = None


def run_rag(
    alert: Alert,
    triage: Optional[dict],
    retriever: Retriever,
    *,
    top_k: int = 5,
    min_score: Optional[float] = None,
    valid_mitre: Optional[frozenset[str]] = None,
) -> RagOutcome:
    started = time.perf_counter()
    if valid_mitre is None:
        try:
            valid_mitre = load_valid_mitre()
        except OSError:
            valid_mitre = None
    query = build_query(alert, triage)
    evidence: list[Evidence] = []
    rejected: list[dict[str, str]] = []
    error: Optional[str] = None
    seen: set[str] = set()

    try:
        sources = list(retriever.retrieve(query, top_k=top_k))
    except Exception as exc:        # a missing index or a crashed store must not stop the workflow
        sources, error = [], sanitize(f"{type(exc).__name__}: {exc}", 200)

    for source in sources:
        score = getattr(source, "score", None)
        if min_score is not None and score is not None and score < min_score:
            continue
        reason = screen_passage(source, valid_mitre)
        if reason:
            rejected.append({"ref": str(getattr(source, "source_id", "?"))[:40], "reason": reason})
            continue
        item = Evidence.from_rag_source(source)
        if item.ref in seen:
            continue
        seen.add(item.ref)
        item.text = sanitize(item.text, MAX_EVIDENCE_CHARS)
        evidence.append(item)

    audit = AgentOutput(
        agent_name="rag",
        input={"query": query, "top_k": top_k},
        output={"retrieved": len(sources), "kept": len(evidence), "refs": [e.ref for e in evidence],
                "rejected": rejected, "error": error},
        tool_calls=[{"tool": "retrieve", "args": {"query": query, "top_k": top_k}, "ok": error is None}],
        model=type(retriever).__name__,
        latency_ms=round((time.perf_counter() - started) * 1000, 1),
    )
    return RagOutcome(evidence=evidence, rejected=rejected, audit=audit, error=error)


def make_rag_node(retriever: Retriever, **kwargs: Any) -> Callable[[SOCState], dict]:
    def rag_node(state: SOCState) -> dict:
        alert = Alert.model_validate(state["alert"])
        outcome = run_rag(alert, state.get("triage"), retriever, **kwargs)
        return {"evidence": [item.model_dump() for item in outcome.evidence],
                "audit": [outcome.audit.model_dump()]}

    return rag_node

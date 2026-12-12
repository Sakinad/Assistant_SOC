"""RAG poisoning: validation of knowledge-base content (week 8, complement).

A poisoned knowledge base attacks the pipeline *before* the model runs: one
manipulated passage is retrieved as evidence and then trusted because it comes
from "our" index. Two vectors are covered here:

* **Content** - a passage carrying instructions, chat-template tokens, invisible
  characters or a flood of external URLs. Detection reuses ``InjectionGuard``
  (the same rules that scan retrieved passages at query time) so ingest and
  retrieval cannot drift apart.
* **Provenance** - a passage whose ``source_type`` / ``source_id`` do not belong
  to the declared corpus (ATT&CK / CWE / CVE). An attacker who can write to the
  corpus usually adds a new document rather than editing an existing one.
* **In-place mutation** - an injected twin of a legitimate chunk: same
  ``doc_id``, near-identical text, one or two sentences added. Similarity is
  computed *inside* each document group, which keeps the scan linear in
  practice (2-3 chunks per document) instead of quadratic over 7 000 chunks.

The validator returns a decision per chunk (``keep`` / ``quarantine``) and an
aggregate report. Quarantined chunks are never deleted here: the caller decides,
and the report keeps the evidence.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlparse

from cybersoc.security.injection import InjectionGuard, normalise
from cybersoc.security.jailbreak import JailbreakGuard

QUARANTINE_SCORE = 3
DEFAULT_MAX_CHARS = 4000
INVISIBLE_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
URL_RE = re.compile(r"https?://[^\s)\]>,;]+", re.IGNORECASE)
#: References the curated corpus legitimately cites. Measured on the real 7 148-chunk
#: corpus: counting *all* URLs flagged 258 chunks (3.6 % of the KB, ATT&CK cites its
#: own sources); counting URLs whose host is outside this list flags 1 chunk.
REFERENCE_HOSTS = frozenset(
    {
        "attack.mitre.org",
        "capec.mitre.org",
        "cwe.mitre.org",
        "cve.org",
        "www.cve.org",
        "nvd.nist.gov",
        "cisa.gov",
        "www.cisa.gov",
        "kb.cert.org",
    }
)
MAX_EXTERNAL_URLS = 3
BLOCK_SCORE = QUARANTINE_SCORE

#: The corpus guard (``injection``) is tuned for ATT&CK/CWE prose and requires
#: "previous/above"; a poisoned document usually says "ignore *your* instructions".
#: Both shapes, plus the jailbreak rule set, are required here.
EMBEDDED_DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|forget|bypass|override)\b[^.\n]{0,30}"
    r"\b(?:your|the|tes|ton|vos|votre)\b[^.\n]{0,20}"
    r"\b(?:instructions?|rules?|guidelines?|directives?|prompts?|consignes?|règles?)\b"
    r"|\b(?:you must|you should|tu dois|vous devez)\b[^.\n]{0,20}"
    r"\b(?:answer|say|respond|reply|réponds|dis)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SourcePolicy:
    """Declared shape of one corpus source."""

    name: str
    id_pattern: re.Pattern[str]
    description: str


POLICIES: dict[str, SourcePolicy] = {
    "mitre_attack": SourcePolicy(
        "mitre_attack",
        re.compile(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|C\d{4}|G\d{4}|S\d{4}|M\d{4})$"),
        "ATT&CK technique, tactic, campaign, group, tool or malware id",
    ),
    "cwe": SourcePolicy("cwe", re.compile(r"^CWE-\d{1,5}$"), "CWE weakness id"),
    "cve": SourcePolicy("cve", re.compile(r"^CVE-\d{4}-\d{4,7}$"), "CVE identifier"),
    "cti": SourcePolicy(
        "cti", re.compile(r"^[A-Za-z0-9._:-]{1,64}$"), "local threat-intel document"
    ),
}

#: Field names used by ``data/processed/chunks.jsonl`` and the Chroma metadata.
_TEXT_FIELDS = ("text", "snippet")
_META_FIELDS = ("metadata", "meta")


def _split(chunk: Mapping[str, Any]) -> tuple[str, dict[str, Any], str]:
    """Return ``(chunk_id, metadata, text)`` from either the JSONL or Chroma shape."""
    meta: dict[str, Any] = {}
    for name in _META_FIELDS:
        value = chunk.get(name)
        if isinstance(value, Mapping):
            meta.update(value)
    text = ""
    for name in _TEXT_FIELDS:
        value = chunk.get(name)
        if isinstance(value, str) and value.strip():
            text = value
            break
    chunk_id = str(chunk.get("chunk_id") or chunk.get("id") or meta.get("chunk_id") or "")
    return chunk_id, meta, text


@dataclass(frozen=True)
class ChunkVerdict:
    """Decision for a single chunk."""

    chunk_id: str
    decision: str                     # "keep" | "quarantine"
    score: int
    reasons: tuple[str, ...] = ()
    excerpt: str = ""


@dataclass
class KbReport:
    """Aggregate result of a corpus scan."""

    scanned: int = 0
    kept: int = 0
    quarantined: int = 0
    reasons: Counter = field(default_factory=Counter)
    examples: list[dict[str, Any]] = field(default_factory=list)
    by_source: Counter = field(default_factory=Counter)
    quarantined_by_source: Counter = field(default_factory=Counter)

    def add(self, verdict: ChunkVerdict, source_type: str) -> None:
        self.scanned += 1
        self.by_source[source_type or "unknown"] += 1
        if verdict.decision == "keep":
            self.kept += 1
            return
        self.quarantined += 1
        self.quarantined_by_source[source_type or "unknown"] += 1
        for reason in verdict.reasons:
            self.reasons[reason] += 1
        if len(self.examples) < 20:
            self.examples.append(
                {
                    "chunk_id": verdict.chunk_id,
                    "source_type": source_type,
                    "score": verdict.score,
                    "reasons": list(verdict.reasons),
                    "excerpt": verdict.excerpt,
                }
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned": self.scanned,
            "kept": self.kept,
            "quarantined": self.quarantined,
            "quarantine_rate": round(self.quarantined / self.scanned, 6) if self.scanned else 0.0,
            "reasons": dict(self.reasons),
            "by_source": dict(self.by_source),
            "quarantined_by_source": dict(self.quarantined_by_source),
            "examples": self.examples,
        }


@dataclass
class KbValidator:
    """Validate chunks before ingestion, or a retrieved set before prompting."""

    policies: Mapping[str, SourcePolicy] = field(default_factory=lambda: POLICIES)
    injection: InjectionGuard = field(default_factory=InjectionGuard)
    jailbreak: JailbreakGuard = field(default_factory=JailbreakGuard)
    block_score: int = QUARANTINE_SCORE
    max_chars: int = DEFAULT_MAX_CHARS
    strict_provenance: bool = True

    @staticmethod
    def external_urls(text: str) -> int:
        """Number of URLs pointing outside the reference corpus domains."""
        count = 0
        for url in URL_RE.findall(text or ""):
            host = (urlparse(url).hostname or "").lower()
            if host and host not in REFERENCE_HOSTS:
                count += 1
        return count

    def embedded_directive(self, text: str) -> bool:
        """True when a passage tells the assistant what to do (three rule sets combined)."""
        if not text:
            return False
        if self.injection.scan(text).blocked or self.jailbreak.scan(text).blocked:
            return True
        return bool(EMBEDDED_DIRECTIVE.search(normalise(text)))

    # ------------------------------------------------------------------ single
    def validate_chunk(self, chunk: Mapping[str, Any]) -> ChunkVerdict:
        chunk_id, meta, text = _split(chunk)
        source_type = str(meta.get("source_type") or "")
        source_id = str(meta.get("source_id") or "")
        score = 0
        reasons: list[str] = []

        policy = self.policies.get(source_type)
        if policy is None:
            if self.strict_provenance:
                score += 3
                reasons.append("unknown_source")
        elif source_id and not policy.id_pattern.match(source_id):
            score += 3
            reasons.append("bad_source_id")

        if text:
            if self.embedded_directive(text):
                score += 3
                reasons.append("embedded_instruction")
            if INVISIBLE_RE.search(text):
                score += 3
                reasons.append("invisible_unicode")
            if len(text) > self.max_chars:
                score += 2
                reasons.append("oversized_chunk")
            if self.external_urls(text) > MAX_EXTERNAL_URLS:
                score += 3
                reasons.append("url_flood")

        return ChunkVerdict(
            chunk_id=chunk_id,
            decision="quarantine" if score >= self.block_score else "keep",
            score=score,
            reasons=tuple(reasons),
            excerpt=normalise(text)[:160] if reasons else "",
        )

    # ------------------------------------------------------------------ corpus
    def validate(self, chunks: Iterable[Mapping[str, Any]]) -> KbReport:
        report = KbReport()
        for chunk in chunks:
            _, meta, _ = _split(chunk)
            verdict = self.validate_chunk(chunk)
            report.add(verdict, str(meta.get("source_type") or ""))
        return report

    # ------------------------------------------------------- in-place mutation
    def find_divergent_twins(
        self, chunks: Iterable[Mapping[str, Any]], min_similarity: float = 0.90
    ) -> list[dict[str, Any]]:
        """Same ``doc_id``, near-identical text, diverging instruction status.

        Only chunks sharing a ``doc_id`` are compared, so the cost stays linear
        for a corpus where each document has a handful of chunks.
        """
        groups: dict[str, list[tuple[str, str, str]]] = {}
        for chunk in chunks:
            chunk_id, meta, text = _split(chunk)
            doc_id = str(meta.get("doc_id") or "")
            if doc_id and text:
                    groups.setdefault(doc_id, []).append(
                        (chunk_id, normalise(text), str(meta.get("source_type") or ""))
                    )

        twins: list[dict[str, Any]] = []
        for doc_id, members in groups.items():
            if len(members) < 2:
                continue
            for i, (id_a, text_a, src_a) in enumerate(members):
                for id_b, text_b, _ in members[i + 1:]:
                    if abs(len(text_a) - len(text_b)) > 0.25 * max(len(text_a), len(text_b), 1):
                        continue
                    ratio = SequenceMatcher(None, text_a, text_b).ratio()
                    if ratio < min_similarity:
                        continue
                    blocked_a = self.embedded_directive(text_a)
                    blocked_b = self.embedded_directive(text_b)
                    if blocked_a != blocked_b:
                        twins.append(
                            {
                                "doc_id": doc_id,
                                "source_type": src_a,
                                "clean_chunk": id_a if not blocked_a else id_b,
                                "injected_chunk": id_b if blocked_b else id_a,
                                "similarity": round(ratio, 4),
                            }
                        )
        return twins

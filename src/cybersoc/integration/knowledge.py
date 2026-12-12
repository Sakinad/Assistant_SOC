"""Real knowledge bases for the agents.

``cybersoc.agents.rag_agent`` expects one thing from a retriever:
``retrieve(question, top_k) -> list[Source]``. ``VectorRAG`` provides it, but two
gaps remained:

* there was no retriever that works **without** the embedding model (demos,
  tests, a jury laptop without the index);
* the corpus uses ``source_type`` values (``mitre_attack``, ``cve``) that the
  RAG agent's allowlist rejects, so real passages would have been screened out
  as untrusted.

This module closes both, without touching the agents:

* :class:`VectorKnowledgeBase` — production adapter over ``VectorRAG``;
* :class:`LexicalKnowledgeBase` — BM25 over ``data/processed/chunks.jsonl``,
  same passages as the index, no model needed;
* :class:`EmptyKnowledgeBase` — proves the workflow survives an empty base.

``source_type`` is normalised to the vocabulary the agents already use
(``attack``, ``cwe``, ``kev``, ``cti``). The mapping is in ``SOURCE_TYPE_MAP``.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cybersoc.rag.pipeline import Source
from cybersoc.rag.trust import apply_trust

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*")
MAX_SNIPPET = 800

#: ``metadata.source_type`` of the corpus -> vocabulary of the RAG agent.
#: ``cve`` maps to ``kev`` because the CVE corpus ingested in week 2 *is* the
#: CISA KEV catalogue: it only contains exploited vulnerabilities.
SOURCE_TYPE_MAP = {
    "mitre_attack": "attack",
    "attack": "attack",
    "cwe": "cwe",
    "cve": "kev",
    "kev": "kev",
    "cti": "cti",
    "mock": "mock",
}


def normalise_source_type(raw: str) -> str:
    """Map a corpus label to the agents' vocabulary; unknown labels stay unknown."""
    return SOURCE_TYPE_MAP.get(str(raw).strip().lower(), str(raw).strip().lower() or "unknown")


class KnowledgeBase(Protocol):
    """What ``rag_agent`` needs: ranked, citable passages."""

    def retrieve(self, question: str, top_k: int | None = None) -> Sequence[Source]: ...


class EmptyKnowledgeBase:
    """No knowledge available — the workflow must still run and say so."""

    def retrieve(self, question: str, top_k: int | None = None) -> list[Source]:  # noqa: ARG002
        return []


class VectorKnowledgeBase:
    """Adapter over ``VectorRAG``: same embeddings, same index, same scores."""

    def __init__(self, rag: Any) -> None:
        self._rag = rag

    def retrieve(self, question: str, top_k: int | None = None) -> list[Source]:
        return apply_trust(self._rag.retrieve(question, top_k=top_k))


@dataclass(frozen=True)
class _Chunk:
    chunk_id: str
    source_id: str
    title: str
    source_type: str
    text: str
    length: int


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


class LexicalKnowledgeBase:
    """BM25 (k1=1.5, b=0.75) over the processed chunks.

    Loaded once (~1 s for 7 148 passages), then queried in milliseconds. It reads
    the exact file the vector index was built from, so only the ranking differs
    from the production path — never the corpus.

    The score is a raw BM25 score, **not** a cosine similarity: it ranks
    correctly but must never be compared with ``VectorKnowledgeBase`` scores.
    """

    def __init__(self, path: str | Path, *, k1: float = 1.5, b: float = 0.75) -> None:
        self.path = Path(path)
        self.k1 = k1
        self.b = b
        self._chunks: list[_Chunk] = []
        self._term_freqs: list[Counter[str]] = []
        self._doc_freq: Counter[str] = Counter()
        self._load()

    def _load(self) -> None:
        with self.path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                metadata = row.get("metadata") or {}
                text = str(row.get("text", ""))
                tokens = _tokenize(text)
                self._chunks.append(
                    _Chunk(
                        chunk_id=str(row.get("chunk_id", "")),
                        source_id=str(metadata.get("source_id") or metadata.get("doc_id") or ""),
                        title=str(metadata.get("title") or metadata.get("name") or ""),
                        source_type=normalise_source_type(metadata.get("source_type") or ""),
                        text=text,
                        length=len(tokens),
                    )
                )
                self._term_freqs.append(Counter(tokens))
                self._doc_freq.update(set(tokens))

        total = sum(chunk.length for chunk in self._chunks) or 1
        self._avg_length = total / max(len(self._chunks), 1)
        count = max(len(self._chunks), 1)
        self._idf = {
            term: math.log(1 + (count - freq + 0.5) / (freq + 0.5))
            for term, freq in self._doc_freq.items()
        }

    def __len__(self) -> int:
        return len(self._chunks)

    def _score(self, position: int, terms: list[str]) -> float:
        freqs = self._term_freqs[position]
        length = self._chunks[position].length or 1
        total = 0.0
        for term in terms:
            tf = freqs.get(term, 0)
            if not tf:
                continue
            denominator = tf + self.k1 * (1 - self.b + self.b * length / self._avg_length)
            total += self._idf.get(term, 0.0) * tf * (self.k1 + 1) / denominator
        return total

    def retrieve(self, question: str, top_k: int | None = None) -> list[Source]:
        terms = _tokenize(question)
        if not terms or not self._chunks:
            return []
        wanted = max(1, top_k or 5)
        scored = [(self._score(pos, terms), pos) for pos in range(len(self._chunks))]
        scored = [item for item in scored if item[0] > 0]
        scored.sort(reverse=True)

        sources: list[Source] = []
        for rank, (score, pos) in enumerate(scored[:wanted], start=1):
            chunk = self._chunks[pos]
            sources.append(
                Source(
                    index=rank,
                    chunk_id=chunk.chunk_id,
                    source_id=chunk.source_id,
                    title=chunk.title,
                    source_type=chunk.source_type,
                    score=round(score, 3),
                    snippet=chunk.text[:MAX_SNIPPET],
                )
            )
        return apply_trust(sources)

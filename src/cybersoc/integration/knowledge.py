"""Knowledge bases the agents can query.

Two implementations behind one protocol, so the agents never depend on Chroma:

* :class:`VectorKnowledgeBase` wraps the week-4 pipeline: same embeddings, same
  index, same scores as the API. This is the production path.
* :class:`LexicalKnowledgeBase` is a BM25 reader over ``data/processed/chunks.jsonl``.
  It exists so the integration can be demonstrated and tested on a machine
  without the embedding model (or on Colab before the index is downloaded).

The score of the lexical retriever is a raw BM25 score, not a cosine similarity:
it ranks passages correctly but must not be compared with ``VectorKnowledgeBase``
scores in the same table.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cybersoc.rag.pipeline import Source

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]*")
MAX_SNIPPET = 400


class KnowledgeBase(Protocol):
    """What the agents need: a ranked list of citable passages."""

    def search(self, query: str, top_k: int = 5) -> list[Source]: ...


class EmptyKnowledgeBase:
    """No knowledge available — used to prove the agent still answers (or refuses)."""

    def search(self, query: str, top_k: int = 5) -> list[Source]:  # noqa: ARG002
        return []


class VectorKnowledgeBase:
    """Adapter over ``VectorRAG`` — the agents get the same retrieval as the API."""

    def __init__(self, rag: Any) -> None:
        self._rag = rag

    def search(self, query: str, top_k: int = 5) -> list[Source]:
        return self._rag.retrieve(query, top_k=top_k)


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

    Loaded once, then queried in milliseconds. The corpus is read from the same
    file the vector index was built from, so the two retrievers see identical
    passages — only the ranking differs.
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
                tokens = _tokenize(row.get("text", ""))
                self._chunks.append(
                    _Chunk(
                        chunk_id=str(row.get("chunk_id", "")),
                        source_id=str(metadata.get("source_id") or metadata.get("doc_id") or ""),
                        title=str(metadata.get("title") or metadata.get("name") or ""),
                        source_type=str(metadata.get("source_type") or "unknown"),
                        text=str(row.get("text", "")),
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
            idf = self._idf.get(term, 0.0)
            denominator = tf + self.k1 * (1 - self.b + self.b * length / self._avg_length)
            total += idf * tf * (self.k1 + 1) / denominator
        return total

    def search(self, query: str, top_k: int = 5) -> list[Source]:
        terms = _tokenize(query)
        if not terms or not self._chunks:
            return []
        scored = [(self._score(pos, terms), pos) for pos in range(len(self._chunks))]
        scored = [item for item in scored if item[0] > 0]
        scored.sort(reverse=True)

        sources: list[Source] = []
        for rank, (score, pos) in enumerate(scored[: max(1, top_k)], start=1):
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
        return sources

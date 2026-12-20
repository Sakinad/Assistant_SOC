"""Source trust weights applied to retrieval scores (week 7 hardening).

A passage from MITRE ATT&CK and a passage from a local CTI report are not the
same evidence. Until now both entered the prompt with a raw similarity score,
so a fringe report could outrank the reference corpus purely on wording.

The rule is deliberately simple and auditable: a fixed weight per source type,
multiplied with the similarity, then re-sorted. Weights are not learned — a
learned weight would need labelled relevance data we do not have.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any, TypeVar

#: Reference corpora keep their full score; CTI is discounted because it has no
#: official origin and is only content-checked (see ``ingest_guard``).
TRUST_WEIGHTS: dict[str, float] = {
    "mitre_attack": 1.0,
    "attack": 1.0,
    "cwe": 1.0,
    "kev": 1.0,
    "cve": 1.0,
    "cti": 0.6,
    "mock": 1.0,
}

#: Unknown provenance is not rejected, only discounted below the reference set.
DEFAULT_TRUST = 0.8

T = TypeVar("T")


def trust_for(source_type: str | None) -> float:
    return TRUST_WEIGHTS.get((source_type or "").strip().lower(), DEFAULT_TRUST)


def weighted_score(score: float, source_type: str | None) -> float:
    return round(float(score) * trust_for(source_type), 6)


def apply_trust(sources: Iterable[T]) -> list[T]:
    """Rewrite ``score`` with the trust weight and re-sort descending.

    Works on any object exposing ``score`` and ``source_type`` (``Source`` from
    the pipeline, or the agent's evidence), so callers do not need to convert.
    The original score is kept in ``raw_score`` when the attribute exists.
    """
    items: list[Any] = list(sources)
    for item in items:
        raw = float(getattr(item, "score", 0.0) or 0.0)
        if not hasattr(item, "raw_score"):
            try:
                item.raw_score = raw
            except AttributeError:
                pass
        try:
            item.score = weighted_score(raw, getattr(item, "source_type", None))
        except AttributeError:
            continue

    items.sort(key=lambda item: float(getattr(item, "score", 0.0)), reverse=True)

    for position, item in enumerate(items, start=1):
        if hasattr(item, "index"):
            try:
                item.index = position
            except AttributeError:
                pass
    return items


def describe_weights() -> Sequence[tuple[str, float]]:
    """Human-readable table, used by the documentation and the CLI."""
    return tuple(sorted(TRUST_WEIGHTS.items()))

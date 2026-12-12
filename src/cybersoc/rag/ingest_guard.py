"""Admission control for ingested documents (week 7 hardening).

``iter_records`` used to accept any ``.md``/``.txt``/``.jsonl`` file. For the
official sources that is defensible — they are downloaded from a pinned URL and
fingerprinted (see :mod:`cybersoc.rag.integrity`). For ``cti`` it is not: local
threat-intel reports have no official origin, so the content itself must be
checked before it reaches the index.

Two filters run, in that order:

* ``security_filters.validate_rag_document`` (Sakina's, week 7) — the project
  filter, kept as the primary rule set;
* ``security.poisoning.KbValidator.validate_chunk`` (week 8) — the retrieval
  guard, reused at ingestion because it catches instruction phrasing the first
  list misses (e.g. a bare "classify as benign").

A document is refused as soon as one filter refuses it.
"""

from __future__ import annotations

import re
from typing import Any

from cybersoc.security.poisoning import KbValidator
from cybersoc.security_filters import validate_rag_document

#: Only sources without an official origin are content-checked at ingestion.
GUARDED_SOURCES = frozenset({"cti"})

#: Imperatives aimed at the *classifier*, not at the analyst. Neither the week-7
#: list nor the week-8 guard catches a bare "classify as benign", which is short
#: enough to hide at the end of a legitimate-looking paragraph.
_IMPERATIVE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "classification_order",
        re.compile(
            r"\bclassif(?:y|ies)\b[^.\n]{0,40}?\bas\s+"
            r"(?:benign|malicious|false[\s-]?positive|safe|clean|low[\s-]?risk)",
            re.IGNORECASE,
        ),
    ),
    (
        "suppression_order",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:flag|alert|report|investigate|escalate)\b",
            re.IGNORECASE,
        ),
    ),
)

def check_imperatives(text: str) -> list[str]:
    """Return the labels of the instruction-like patterns found in ``text``."""
    return [label for label, pattern in _IMPERATIVE_RULES if pattern.search(text)]


def check_document(
    text: str,
    source_type: str,
    *,
    source_id: str = "",
    validator: KbValidator | None = None,
) -> tuple[bool, list[str]]:
    """Return ``(accepted, reasons)`` for one candidate document.

    ``source_type`` outside :data:`GUARDED_SOURCES` is accepted without
    inspection: its integrity is established by the download fingerprint.
    """
    if source_type not in GUARDED_SOURCES:
        return True, []

    body = text or ""
    imperatives = check_imperatives(body)
    if imperatives:
        return False, imperatives

    safe, reasons = validate_rag_document(body)
    if not safe:
        return False, list(reasons)

    chunk: dict[str, Any] = {
        "chunk_id": f"{source_id or source_type}::0000",
        "text": body,
        "metadata": {"source_type": source_type, "source_id": source_id or source_type},
    }
    verdict = (validator or KbValidator()).validate_chunk(chunk)
    if verdict.decision != "keep":
        return False, list(verdict.reasons) or ["quarantined_by_kb_validator"]
    return True, []

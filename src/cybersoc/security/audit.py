"""Append-only audit trail for RAG answers.

A SOC assistant must be able to answer, months later, *why* a given answer was
produced: which question, which passages, which prompt version, which model,
and whether a guard refused it. The API already logs its own requests; this log
covers the retrieval and generation layer itself, so the trail survives a
different caller (script, notebook, agent).

Format: one JSON object per line (JSONL), UTF-8, no schema migration needed.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

MAX_TEXT = 2000


class AuditLog:
    """Write one JSONL event per answer, with size-based rotation."""

    def __init__(
        self,
        path: str | Path = "data/audit/rag_audit.jsonl",
        *,
        max_bytes: int = 5_000_000,
    ) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes

    # -- writing -----------------------------------------------------------
    def record(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime()), **event}
        self._rotate_if_needed()
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False, default=_jsonable) + "\n")
        return payload

    def log_answer(self, result: Any, *, guard_rules: tuple[str, ...] = ()) -> dict[str, Any]:
        """Log one :class:`cybersoc.rag.pipeline.RagAnswer` (duck-typed)."""
        sources = getattr(result, "sources", []) or []
        return self.record(
            {
                "event": "rag.answer",
                "question": _clip(getattr(result, "question", "")),
                "status": getattr(result, "status", ""),
                "blocked_by": getattr(result, "blocked_by", ""),
                "guard_rules": list(guard_rules),
                "answer": _clip(getattr(result, "answer", "")),
                "model": getattr(result, "model", ""),
                "prompt_version": getattr(result, "prompt_version", ""),
                "cited": list(getattr(result, "cited", []) or []),
                "retrieved": getattr(result, "retrieved", 0),
                "latency_ms": getattr(result, "latency_ms", 0.0),
                "attributed": bool(getattr(result, "attributed", False)),
                "sources": [
                    {
                        "index": getattr(source, "index", 0),
                        "source_id": getattr(source, "source_id", ""),
                        "source_type": getattr(source, "source_type", ""),
                        "score": round(float(getattr(source, "score", 0.0)), 4),
                    }
                    for source in sources
                ],
            }
        )

    # -- housekeeping ------------------------------------------------------
    def _rotate_if_needed(self) -> None:
        if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
            rotated = self.path.with_suffix(self.path.suffix + ".1")
            rotated.unlink(missing_ok=True)
            self.path.rename(rotated)

    def lines(self) -> list[dict[str, Any]]:
        """Read the log back (used by the tests and by an auditor)."""
        if not self.path.exists():
            return []
        return [
            json.loads(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


def _clip(text: str) -> str:
    text = " ".join(str(text).split())
    return text[:MAX_TEXT]


def _jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    return str(value)

"""Tracing of RAG and agent executions (week 7).

A logged answer tells *what* came out; a trace tells *where the time went* and
*which stage produced what*. This module records named spans (retrieval, prompt,
generation, validation, tool call...) with their duration and attributes.

Two modes, one code path:

* **local**: spans are kept in memory and can be written to JSON — used by the
  tests and by ``scripts/trace_agents.py`` without any tracking server;
* **MLflow**: when enabled, every span is also sent to MLflow as a native trace
  (``mlflow.start_span``), so it appears in the trace UI next to the run.

Instrumentation must never break execution: if MLflow is unavailable, the
exporter silently degrades to local recording.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: Attribute values MLflow accepts as-is; everything else is stringified.
_PRIMITIVES = (str, int, float, bool)


@dataclass
class SpanRecord:
    """One timed step of an execution."""

    name: str
    duration_ms: float
    depth: int = 0
    seq: int = 0
    attributes: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "duration_ms": self.duration_ms,
            "depth": self.depth,
            "seq": self.seq,
            "attributes": self.attributes,
            "error": self.error,
        }


class Tracer:
    """Collect spans for one execution.

    Args:
        enabled: when false, :meth:`span` still yields an attributes dict but
            records nothing — instrumentation stays in the code for free.
        mlflow_export: also emit the spans to MLflow as a native trace.
        clock: injectable timer, so tests do not depend on wall time.
    """

    def __init__(
        self,
        enabled: bool = True,
        *,
        mlflow_export: bool = False,
        clock: Any = time.perf_counter,
    ) -> None:
        self.enabled = enabled
        self.mlflow_export = mlflow_export and enabled
        self.spans: list[SpanRecord] = []
        self._clock = clock
        self._depth = 0
        self._seq = 0

    # -- span recording ----------------------------------------------------
    @contextmanager
    def span(self, name: str, **attributes: Any) -> Iterator[dict[str, Any]]:
        """Record one span.

        Yields the attribute dict, so the caller can annotate the span with what
        it learned::

            with tracer.span("rag.retrieve", question=q) as span:
                sources = self.retrieve(q)
                span["sources"] = len(sources)
        """
        captured: dict[str, Any] = dict(attributes)
        if not self.enabled:
            yield captured
            return

        started = self._clock()
        depth = self._depth
        self._depth += 1
        seq = self._seq
        self._seq += 1
        error: str | None = None
        try:
            with self._mlflow_span(name, captured) as live:
                try:
                    yield captured
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
                    raise
                finally:
                    if live is not None:
                        live.set_attributes(_serialisable(captured))
        finally:
            self._depth = depth
            self.spans.append(
                SpanRecord(
                    name=name,
                    duration_ms=round((self._clock() - started) * 1000, 2),
                    depth=depth,
                    seq=seq,
                    attributes=dict(captured),
                    error=error,
                )
            )

    # -- MLflow export -----------------------------------------------------
    @contextmanager
    def _mlflow_span(self, name: str, attributes: dict[str, Any]) -> Iterator[Any]:
        """Open an MLflow span, or nothing when export is disabled/unavailable."""
        if not self.mlflow_export:
            yield None
            return
        try:
            import mlflow
        except ImportError:  # pragma: no cover - MLflow is an optional runtime
            yield None
            return
        with mlflow.start_span(name=name, attributes=_serialisable(attributes)) as live:
            yield live

    # -- output ------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        """Serialisable summary of the execution."""
        return {
            "span_count": len(self.spans),
            "total_ms": round(sum(span.duration_ms for span in self.spans if span.depth == 0), 2),
            "spans": [span.to_dict() for span in self.spans],
        }

    def save(self, path: str | Path) -> Path:
        """Write the trace as JSON and return the path."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return target


def _serialisable(attributes: dict[str, Any]) -> dict[str, Any]:
    """Keep primitives, stringify the rest (MLflow span attributes are scalar)."""
    cleaned: dict[str, Any] = {}
    for key, value in attributes.items():
        cleaned[str(key)] = value if isinstance(value, _PRIMITIVES) else str(value)
    return cleaned

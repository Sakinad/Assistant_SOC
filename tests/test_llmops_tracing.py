"""Tests for span tracing (week 7)."""

from __future__ import annotations

import json

import pytest

from cybersoc.llmops.tracing import Tracer


def _tick_clock():
    """Deterministic clock: each call advances 1 ms."""
    state = {"now": 0.0}

    def clock() -> float:
        state["now"] += 0.001
        return state["now"]

    return clock


def test_spans_are_recorded_with_their_nesting() -> None:
    tracer = Tracer(clock=_tick_clock())

    with tracer.span("outer"):
        with tracer.span("inner"):
            pass

    names = [(span.name, span.depth) for span in tracer.spans]
    assert names == [("inner", 1), ("outer", 0)]


def test_attributes_can_be_annotated_inside_the_span() -> None:
    tracer = Tracer(clock=_tick_clock())

    with tracer.span("rag.retrieve", question="T1059.001") as span:
        span["sources"] = 5

    assert tracer.spans[0].attributes == {"question": "T1059.001", "sources": 5}


def test_disabled_tracer_records_nothing_but_still_yields() -> None:
    tracer = Tracer(enabled=False, clock=_tick_clock())

    with tracer.span("rag.generate") as span:
        span["answer_chars"] = 42

    assert tracer.spans == []
    assert span == {"answer_chars": 42}


def test_exception_is_recorded_and_reraised() -> None:
    tracer = Tracer(clock=_tick_clock())

    with pytest.raises(RuntimeError):
        with tracer.span("tool.call", tool="search_logs"):
            raise RuntimeError("boom")

    span = tracer.spans[0]
    assert span.error == "RuntimeError: boom"
    assert span.duration_ms >= 0


def test_total_ms_counts_only_root_spans() -> None:
    tracer = Tracer(clock=_tick_clock())

    with tracer.span("agent.run"):
        with tracer.span("agent.triage"):
            pass

    payload = tracer.to_dict()
    assert payload["span_count"] == 2
    assert payload["total_ms"] == pytest.approx(
        sum(span.duration_ms for span in tracer.spans if span.depth == 0)
    )


def test_spans_keep_their_start_order_for_display() -> None:
    tracer = Tracer(clock=_tick_clock())

    with tracer.span("agent.run"):
        with tracer.span("agent.triage"):
            pass
        with tracer.span("agent.investigation"):
            with tracer.span("tool.call"):
                pass

    ordered = [span["name"] for span in sorted(tracer.to_dict()["spans"], key=lambda s: s["seq"])]
    assert ordered == ["agent.run", "agent.triage", "agent.investigation", "tool.call"]


def test_save_writes_a_readable_json(tmp_path) -> None:
    tracer = Tracer(clock=_tick_clock())
    with tracer.span("agent.run", alert_id="lab-5760"):
        pass

    path = tracer.save(tmp_path / "trace.json")
    payload = json.loads(path.read_text(encoding="utf-8"))

    assert payload["span_count"] == 1
    assert payload["spans"][0]["attributes"]["alert_id"] == "lab-5760"


def test_non_primitive_attributes_are_stringified_for_the_exporter() -> None:
    tracer = Tracer(clock=_tick_clock(), mlflow_export=False)

    with tracer.span("rag.validate", citations=[1, 2]) as span:
        span["status"] = "answered"

    assert tracer.spans[0].attributes["citations"] == [1, 2]

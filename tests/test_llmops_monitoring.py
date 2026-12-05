"""Tests for the monitoring report (week 7)."""

from __future__ import annotations

from cybersoc.llmops.monitoring import (
    Thresholds,
    check_guardrails,
    compare_batches,
    latest_by_config,
    render_markdown,
)


def _run(config: str, start: int, accuracy: float = 0.8, latency: float = 2_000.0,
         refusals: float = 0.0, refused_off_topic: float = 1.0) -> dict:
    return {
        "config": config,
        "run_id": f"{config}-{start}",
        "start_time": start,
        "metrics": {
            "accuracy": accuracy,
            "refusals": refusals,
            "avg_latency_ms": latency,
            "refused_off_topic": refused_off_topic,
        },
    }


def test_latest_run_is_kept_per_configuration() -> None:
    runs = [_run("vector", 1, accuracy=0.4), _run("vector", 5, accuracy=0.6), _run("graph", 3)]
    latest = latest_by_config(runs)

    assert latest["vector"]["start_time"] == 5
    assert latest["graph"]["start_time"] == 3


def test_guardrails_pass_on_acceptable_metrics() -> None:
    rows = check_guardrails({"vector": _run("vector", 1)})

    assert rows
    assert all(row["ok"] for row in rows)


def test_guardrails_fail_on_low_accuracy() -> None:
    rows = check_guardrails({"vector": _run("vector", 1, accuracy=0.2)})
    failures = [row for row in rows if not row["ok"]]

    assert [row["check"] for row in failures] == ["exactitude minimale"]


def test_guardrails_fail_on_high_latency() -> None:
    rows = check_guardrails({"vector": _run("vector", 1, latency=25_000.0)})
    failures = [row["check"] for row in rows if not row["ok"]]

    assert failures == ["latence maximale"]


def test_guardrails_fail_when_the_off_topic_question_is_answered() -> None:
    rows = check_guardrails({"hybrid": _run("hybrid", 1, refused_off_topic=0.0)})
    failures = [row for row in rows if not row["ok"]]

    assert failures[0]["check"] == "refus hors sujet"
    assert failures[0]["detail"] == "a repondu hors sujet"


def test_guardrails_report_missing_metrics_instead_of_crashing() -> None:
    rows = check_guardrails({"vector": {"config": "vector", "metrics": {"accuracy": 0.8}}})

    assert len(rows) == 1
    assert rows[0]["ok"] is False
    assert "avg_latency_ms" in rows[0]["detail"]


def test_custom_threshold_is_applied() -> None:
    rows = check_guardrails({"vector": _run("vector", 1, accuracy=0.5)},
                            Thresholds(min_accuracy=0.6))
    assert [row["check"] for row in rows if not row["ok"]] == ["exactitude minimale"]


def test_no_regression_between_two_stable_batches() -> None:
    previous = {"vector": _run("vector", 1, accuracy=0.4, latency=3_000.0)}
    current = {"vector": _run("vector", 9, accuracy=0.4, latency=3_100.0)}

    rows = compare_batches(previous, current)
    assert rows[0]["compared"] is True
    assert rows[0]["regression"] is False
    assert rows[0]["detail"] == "stable"


def test_accuracy_drop_is_a_regression() -> None:
    previous = {"vector": _run("vector", 1, accuracy=0.8)}
    current = {"vector": _run("vector", 9, accuracy=0.6)}

    row = compare_batches(previous, current)[0]
    assert row["accuracy_delta_pp"] == -20.0
    assert row["regression"] is True
    assert row["detail"] == "exactitude en baisse"


def test_latency_increase_is_a_regression() -> None:
    previous = {"graph": _run("graph", 1, latency=1_000.0)}
    current = {"graph": _run("graph", 9, latency=2_000.0)}

    row = compare_batches(previous, current)[0]
    assert row["latency_delta_pct"] == 100.0
    assert row["regression"] is True


def test_configuration_present_in_one_batch_only_is_reported() -> None:
    rows = compare_batches({"vector": _run("vector", 1)}, {"graph": _run("graph", 9)})

    assert {row["compared"] for row in rows} == {False}
    assert all(row["regression"] is False for row in rows)


def test_markdown_contains_the_table_and_the_verdict() -> None:
    latest = {"vector": _run("vector", 1, accuracy=0.4)}
    guardrails = check_guardrails(latest)
    markdown = render_markdown(
        latest,
        guardrails,
        compare_batches(latest, latest),
        generated_at="2026-12-05T00:00:00+00:00",
        source="sqlite:///mlruns/mlflow.db",
    )

    assert "| vector | 40 % |" in markdown
    assert "**3/3 contrôles passent.**" in markdown
    assert "stable" in markdown


def test_markdown_states_when_there_is_no_previous_batch() -> None:
    latest = {"vector": _run("vector", 1)}
    markdown = render_markdown(latest, check_guardrails(latest), [])

    assert "Aucun lot précédent" in markdown

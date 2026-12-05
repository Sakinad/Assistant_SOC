"""Tests for the MLflow tracking layer (week 5).

The mapping from an evaluation summary to MLflow runs is pure Python and is
tested on a fixed summary. The end-to-end logging test is skipped when MLflow is
not installed, so the offline suite still runs on a bare clone.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cybersoc.llmops.tracking import (
    CONFIGS,
    build_run_specs,
    portable_tracking_uri,
)

SUMMARY = {
    "model": "Qwen/Qwen2.5-1.5B-Instruct",
    "device": "cuda",
    "top_k": 5,
    "probes": 6,
    "scored_probes": 5,
    "retrieval_snapshot": "2026-12-04T22:30:10Z",
    "no_rag": {"hits": 3, "of": 5, "accuracy": 0.6, "refusals": 1, "avg_latency_ms": 8139.7},
    "vector": {"hits": 2, "of": 5, "accuracy": 0.4, "refusals": 2, "avg_latency_ms": 3247.6},
    "graph": {"hits": 4, "of": 5, "accuracy": 0.8, "refusals": 1, "avg_latency_ms": 1424.4},
    "hybrid": {"hits": 4, "of": 5, "accuracy": 0.8, "refusals": 0, "avg_latency_ms": 2011.0},
    "off_topic": {
        "no_rag": {"refused": True},
        "vector": {"refused": True},
        "graph": {"refused": True},
        "hybrid": {"refused": True},
    },
}


def test_one_run_per_configuration_in_report_order() -> None:
    specs = build_run_specs(SUMMARY)
    assert [spec["config"] for spec in specs] == list(CONFIGS)


def test_shared_params_are_identical_across_runs() -> None:
    specs = build_run_specs(SUMMARY)
    for name in ("model", "device", "top_k", "retrieval_snapshot"):
        values = {spec["params"][name] for spec in specs}
        assert len(values) == 1, f"{name} differs between runs"
        assert next(iter(values)) == SUMMARY[name]


def test_accuracy_is_reported_as_ratio_and_percentage() -> None:
    specs = {spec["config"]: spec for spec in build_run_specs(SUMMARY)}
    assert specs["no_rag"]["metrics"]["accuracy"] == pytest.approx(0.6)
    assert specs["no_rag"]["metrics"]["accuracy_pct"] == pytest.approx(60.0)
    assert specs["vector"]["metrics"]["accuracy_pct"] == pytest.approx(40.0)


def test_hits_and_refusals_are_carried_over() -> None:
    specs = {spec["config"]: spec for spec in build_run_specs(SUMMARY)}
    assert specs["graph"]["metrics"]["hits"] == 4
    assert specs["vector"]["metrics"]["refusals"] == 2
    assert specs["hybrid"]["metrics"]["refusals"] == 0


def test_off_topic_refusal_is_logged_as_a_metric() -> None:
    summary = json.loads(json.dumps(SUMMARY))
    summary["off_topic"]["hybrid"]["refused"] = False
    specs = {spec["config"]: spec for spec in build_run_specs(summary)}
    assert specs["no_rag"]["metrics"]["refused_off_topic"] == 1.0
    assert specs["hybrid"]["metrics"]["refused_off_topic"] == 0.0


def test_missing_configuration_is_skipped_not_invented() -> None:
    summary = {k: v for k, v in SUMMARY.items() if k != "graph"}
    specs = build_run_specs(summary)
    assert "graph" not in [spec["config"] for spec in specs]
    assert len(specs) == 3


def test_accuracy_falls_back_to_hits_when_absent() -> None:
    summary = json.loads(json.dumps(SUMMARY))
    del summary["vector"]["accuracy"]
    specs = {spec["config"]: spec for spec in build_run_specs(summary)}
    assert specs["vector"]["metrics"]["accuracy"] == pytest.approx(0.4)


def test_logging_writes_one_mlflow_run_per_configuration(tmp_path: Path) -> None:
    pytest.importorskip("mlflow")
    from cybersoc.llmops.tracking import log_evaluation

    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps(SUMMARY), encoding="utf-8")

    result = log_evaluation(
        summary_path,
        tracking_uri=(f"sqlite:///{(tmp_path / 'mlruns' / 'mlflow.db').as_posix()}"),
        run_name="test-batch",
    )

    assert [run["config"] for run in result["runs"]] == list(CONFIGS)
    assert result["experiment_id"] is not None
    assert len({run["run_id"] for run in result["runs"]}) == len(CONFIGS)

    # The runs must be readable back from the store, not only returned in memory.
    import mlflow
    from mlflow.tracking import MlflowClient

    client = MlflowClient(tracking_uri=result["tracking_uri"])
    stored = client.search_runs([result["experiment_id"]])
    assert len(stored) == len(CONFIGS)
    assert {run.data.tags["config"] for run in stored} == set(CONFIGS)
    assert all("accuracy" in run.data.metrics for run in stored)

    # Artifacts must be attached to every run.
    for run in stored:
        assert client.list_artifacts(run.info.run_id, "results")
    mlflow.end_run()


def test_logging_rejects_a_missing_summary(tmp_path: Path) -> None:
    pytest.importorskip("mlflow")
    from cybersoc.llmops.tracking import log_evaluation

    with pytest.raises(FileNotFoundError):
        log_evaluation(
            tmp_path / "absent.json",
            tracking_uri=(f"sqlite:///{(tmp_path / 'mlruns' / 'mlflow.db').as_posix()}"),
        )


def test_sqlite_uri_inside_the_repo_is_made_relative(tmp_path: Path) -> None:
    uri = f"sqlite:///{(tmp_path / 'mlruns' / 'mlflow.db').as_posix()}"
    assert portable_tracking_uri(uri, tmp_path) == "sqlite:///mlruns/mlflow.db"


def test_uri_outside_the_repo_is_left_untouched(tmp_path: Path) -> None:
    uri = f"sqlite:///{(tmp_path / 'elsewhere' / 'mlflow.db').as_posix()}"
    assert portable_tracking_uri(uri, tmp_path / "repo") == uri


def test_non_sqlite_uri_is_left_untouched(tmp_path: Path) -> None:
    assert portable_tracking_uri("http://localhost:5000", tmp_path) == "http://localhost:5000"


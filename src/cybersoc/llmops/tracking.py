"""MLflow tracking for the RAG evaluation runs (week 5).

The evaluation itself (``scripts/eval_four_configs.py`` and its Colab variant)
writes a plain JSON summary. This module turns that summary into MLflow runs so
the numbers are *tracked* rather than copied by hand into a document:

* one run per configuration (``no_rag``, ``vector``, ``graph``, ``hybrid``),
* parameters that must be identical for a comparison to be fair (model, device,
  ``top_k``, retrieval snapshot date),
* metrics: hits, accuracy, refusals, average latency, and whether the off-topic
  probe was refused,
* the raw summary attached as an artifact.

``build_run_specs`` is pure Python so it can be tested without MLflow installed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: Configurations compared by the evaluation, in report order.
CONFIGS = ("no_rag", "vector", "graph", "hybrid")

#: MLflow experiment holding every RAG evaluation run.
EXPERIMENT = "cybersoc-rag-eval"

#: Parameters shared by all runs of one evaluation batch.
SHARED_PARAMS = ("model", "device", "top_k", "retrieval_snapshot")


def build_run_specs(summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Map an evaluation summary to one MLflow run specification per config.

    Args:
        summary: Content of ``results/week5_four_configs_summary.json``.

    Returns:
        A list of ``{"config", "params", "metrics"}`` dictionaries, ordered as
        :data:`CONFIGS`. Configurations missing from the summary are skipped, so
        a partial run can be logged without inventing metrics.
    """
    scored_probes = int(summary.get("scored_probes") or 0)
    shared = {name: summary.get(name) for name in SHARED_PARAMS}
    off_topic = summary.get("off_topic") or {}

    specs: list[dict[str, Any]] = []
    for config in CONFIGS:
        block = summary.get(config)
        if not isinstance(block, dict):
            continue
        hits = int(block.get("hits", 0))
        accuracy = float(
            block.get("accuracy", hits / scored_probes if scored_probes else 0.0)
        )
        refused_off_topic = bool((off_topic.get(config) or {}).get("refused"))
        metrics = {
            "hits": float(hits),
            "scored_probes": float(scored_probes),
            "accuracy": round(accuracy, 4),
            "accuracy_pct": round(accuracy * 100, 1),
            "refusals": float(block.get("refusals", 0)),
            "avg_latency_ms": round(float(block.get("avg_latency_ms", 0.0)), 1),
            "refused_off_topic": 1.0 if refused_off_topic else 0.0,
        }
        specs.append(
            {
                "config": config,
                "params": {**shared, "config": config},
                "metrics": metrics,
            }
        )
    return specs


def portable_tracking_uri(tracking_uri: str, root: str | Path) -> str:
    """Make a SQLite tracking URI relative to the repository root.

    Run identifiers are only meaningful with their store, so they are written to
    a versioned JSON file. An absolute path would leak one machine's layout into
    a shared repository; a relative one stays reproducible.

    Args:
        tracking_uri: URI actually used to connect.
        root: Repository root used as the reference directory.

    Returns:
        ``sqlite:///mlruns/mlflow.db`` when the database lives inside ``root``,
        otherwise the URI unchanged.
    """
    if not tracking_uri.startswith("sqlite:///"):
        return tracking_uri
    db_path = Path(tracking_uri.removeprefix("sqlite:///"))
    try:
        relative = db_path.resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return tracking_uri
    return f"sqlite:///{relative}"


def log_evaluation(
    summary_path: str | Path,
    tracking_uri: str | None = None,
    run_name: str = "s5-norag-vs-vector",
) -> dict[str, Any]:
    """Log one evaluation summary to MLflow, one run per configuration.

    Args:
        summary_path: JSON summary produced by the evaluation script.
        tracking_uri: MLflow tracking URI; defaults to ``Settings.mlflow_tracking_uri``.
        run_name: Prefix used for every run of this batch.

    Returns:
        ``{"experiment", "experiment_id", "tracking_uri", "runs": [...]}`` where
        each run carries its ``config``, ``run_id`` and ``metrics``.
    """
    import mlflow

    summary_path = Path(summary_path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))

    if tracking_uri is None:
        from cybersoc.config import get_settings

        tracking_uri = get_settings().mlflow_tracking_uri

    # SQLite creates the database file but not its directory.
    if tracking_uri.startswith("sqlite:///"):
        Path(tracking_uri.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)

    mlflow.set_tracking_uri(tracking_uri)
    mlflow.set_experiment(EXPERIMENT)
    experiment = mlflow.get_experiment_by_name(EXPERIMENT)

    runs: list[dict[str, Any]] = []
    for spec in build_run_specs(summary):
        with mlflow.start_run(run_name=f"{run_name}-{spec['config']}") as run:
            mlflow.set_tags({"week": "S5", "stage": "evaluation", "config": spec["config"]})
            mlflow.log_params(spec["params"])
            mlflow.log_metrics(spec["metrics"])
            mlflow.log_artifact(str(summary_path), artifact_path="results")
        runs.append(
            {"config": spec["config"], "run_id": run.info.run_id, "metrics": spec["metrics"]}
        )

    return {
        "experiment": EXPERIMENT,
        "experiment_id": experiment.experiment_id if experiment else None,
        "tracking_uri": tracking_uri,
        "runs": runs,
    }

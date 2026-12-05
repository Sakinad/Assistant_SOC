"""Week 7 (S7) — monitoring report from the tracked evaluation runs.

Reads the MLflow store (read-only), applies the guard-rails and, when several
batches exist, compares the last one with the previous one. Writes
``results/monitoring_report.md`` and ``results/monitoring_report.json``.

    python scripts/monitor.py
    python scripts/monitor.py --experiment cybersoc-rag-eval
    mlflow ui --backend-store-uri sqlite:///mlruns/mlflow.db

Exit code 1 when a guard-rail fails or a regression is detected, so the script
can gate a release in CI later.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_MD = PROJECT_ROOT / "results" / "monitoring_report.md"
DEFAULT_JSON = PROJECT_ROOT / "results" / "monitoring_report.json"


def fetch_runs(tracking_uri: str, experiment: str) -> list[dict[str, Any]]:
    """Return the runs of ``experiment`` as plain dictionaries, oldest first."""
    from mlflow.tracking import MlflowClient

    client = MlflowClient(tracking_uri=tracking_uri)
    found = client.get_experiment_by_name(experiment)
    if found is None:
        raise SystemExit(f"experiment not found: {experiment} ({tracking_uri})")

    runs: list[dict[str, Any]] = []
    for run in client.search_runs([found.experiment_id], order_by=["attributes.start_time ASC"]):
        runs.append(
            {
                "run_id": run.info.run_id,
                "run_name": run.info.run_name or "",
                "start_time": run.info.start_time or 0,
                "config": run.data.tags.get("config", ""),
                "metrics": dict(run.data.metrics),
            }
        )
    return runs


def batch_of(run: dict[str, Any]) -> str:
    """Batch identifier: the run name without its trailing ``-<config>``."""
    name, config = run["run_name"], run["config"]
    if config and name.endswith(f"-{config}"):
        return name[: -(len(config) + 1)]
    return name or run["run_id"][:8]


def split_batches(runs: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Group runs by batch, ordered by their earliest start time."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        grouped.setdefault(batch_of(run), []).append(run)
    return sorted(grouped.items(), key=lambda item: min(r["start_time"] for r in item[1]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the RAG monitoring report.")
    parser.add_argument("--tracking-uri", default=None)
    parser.add_argument("--experiment", default="cybersoc-rag-eval")
    parser.add_argument("--out-md", default=str(DEFAULT_MD))
    parser.add_argument("--out-json", default=str(DEFAULT_JSON))
    args = parser.parse_args(argv)

    from cybersoc.config import get_settings
    from cybersoc.llmops.monitoring import (
        check_guardrails,
        compare_batches,
        latest_by_config,
        render_markdown,
    )
    from cybersoc.llmops.tracking import portable_tracking_uri

    tracking_uri = args.tracking_uri or get_settings().mlflow_tracking_uri
    source = f"{portable_tracking_uri(tracking_uri, PROJECT_ROOT)} / {args.experiment}"
    runs = fetch_runs(tracking_uri, args.experiment)
    if not runs:
        raise SystemExit("no run found: log an evaluation first")

    latest = latest_by_config(runs)
    guardrails = check_guardrails(latest)

    batches = split_batches(runs)
    comparisons: list[dict[str, Any]] = []
    if len(batches) >= 2:
        previous = latest_by_config(batches[-2][1])
        current = latest_by_config(batches[-1][1])
        comparisons = compare_batches(previous, current)

    generated_at = datetime.now(UTC).replace(microsecond=0).isoformat()
    report = {
        "generated_at": generated_at,
        "source": source,
        "runs": len(runs),
        "batches": [name for name, _ in batches],
        "latest": {config: {"run_id": run["run_id"], "metrics": run["metrics"]}
                   for config, run in latest.items()},
        "guardrails": guardrails,
        "comparisons": comparisons,
    }

    markdown = render_markdown(
        latest,
        guardrails,
        comparisons if len(batches) >= 2 else None,
        generated_at=generated_at,
        source=report["source"],
    )

    md_path, json_path = Path(args.out_md), Path(args.out_json)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(markdown + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    failed = [row for row in guardrails if not row["ok"]]
    regressions = [row for row in comparisons if row.get("regression")]
    print(markdown)
    print(f"rapport : {md_path}")
    print(f"donnees : {json_path}")

    if failed or regressions:
        print(f"ALERTE : {len(failed)} garde-fou(s) en echec, {len(regressions)} regression(s)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Week 5 (S5) — log the No-RAG / Vector / Graph / Hybrid evaluation in MLflow.

The evaluation is already computed and stored as a JSON summary; this script only
*registers* it in the tracking server, one run per configuration, so the numbers
in the report are backed by an auditable experiment instead of a hand-copied
table.

    python scripts/log_eval_mlflow.py
    python scripts/log_eval_mlflow.py --tracking-uri file:./mlruns
    python scripts/log_eval_mlflow.py --summary results/week5_four_configs_summary.json

The MLflow store (``mlruns/`` by default) is git-ignored: it is a local index,
not a deliverable. The run identifiers are written to
``results/week5_mlflow_runs.json`` so the report can point at them.

UI: ``mlflow ui --backend-store-uri file:./mlruns`` then http://127.0.0.1:5000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_SUMMARY = PROJECT_ROOT / "results" / "week5_four_configs_summary.json"
DEFAULT_OUT = PROJECT_ROOT / "results" / "week5_mlflow_runs.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Log the RAG evaluation in MLflow.")
    parser.add_argument("--summary", default=str(DEFAULT_SUMMARY))
    parser.add_argument(
        "--tracking-uri",
        default=None,
        help="MLflow tracking URI (default: Settings.mlflow_tracking_uri)",
    )
    parser.add_argument("--run-name", default="s5-norag-vs-vector")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)

    from cybersoc.llmops.tracking import log_evaluation, portable_tracking_uri

    summary_path = Path(args.summary)
    if not summary_path.exists():
        print(f"summary not found: {summary_path}", file=sys.stderr)
        return 2

    result = log_evaluation(
        summary_path, tracking_uri=args.tracking_uri, run_name=args.run_name
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    registry = {
        **result,
        "tracking_uri": portable_tracking_uri(result["tracking_uri"], PROJECT_ROOT),
    }
    out_path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")

    print(f"experiment : {result['experiment']} (id {result['experiment_id']})")
    print(f"tracking   : {result['tracking_uri']}")
    for run in result["runs"]:
        metrics = run["metrics"]
        print(
            f"  {run['config']:<7} run={run['run_id']}  "
            f"accuracy={metrics['accuracy_pct']:>5}%  "
            f"refusals={int(metrics['refusals'])}  "
            f"latency={metrics['avg_latency_ms']} ms"
        )
    print(f"run ids    : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

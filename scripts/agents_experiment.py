"""Single-Agent vs Multi-Agent on the labelled alerts.

    python scripts/agents_experiment.py                      # stub model (checks the pipeline)
    CYBERSOC_LLM_URL=http://localhost:8000/v1 CYBERSOC_LLM_MODEL=cybersoc \
        python scripts/agents_experiment.py                  # the fine-tuned model
    python scripts/agents_experiment.py --limit 10 --out results/quick

Writes ``<out>.json`` (every outcome, for the report) and ``<out>.md`` (the table).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cybersoc.agents.experiment import (
    MultiAgentSystem, SingleAgentBaseline, format_report, load_scenarios, run_experiment,
)
from cybersoc.agents.factory import build_soc_workflow

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", default=str(ROOT / "evaluation" / "data" / "alerts_cyber.jsonl"))
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--out", default=str(ROOT / "results" / "week7_single_vs_multi"))
    args = parser.parse_args()

    scenarios = load_scenarios(args.data, args.limit)
    first = build_soc_workflow()                       # reads CYBERSOC_LLM_URL & co. from the environment
    for warning in first.warnings:
        print(f"[warn] {warning}")
    model = first.info["model"]
    systems = [SingleAgentBaseline(first.llm), MultiAgentSystem(lambda: build_soc_workflow(triage_llm=first.llm).workflow)]
    result = run_experiment(scenarios, systems, model_name=model)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    report = format_report(result)
    out.with_suffix(".md").write_text(report, encoding="utf-8")
    print(report)
    print(f"written: {out.with_suffix('.json')} and {out.with_suffix('.md')}")


if __name__ == "__main__":
    main()

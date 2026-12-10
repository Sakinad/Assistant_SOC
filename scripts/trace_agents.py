"""Week 7 (S7) — trace one agent run end to end.

The agents are Chayma's; this script does not modify them. It wraps their public
entry points in spans, and wraps the toolbox so every tool call is timed and
attributed. Output: ``results/week7_agent_traces.json``.

    python scripts/trace_agents.py
    python scripts/trace_agents.py --mlflow        # + native MLflow trace

Everything runs offline: stub model, mocked tools. The point is the *shape* of
the trace (triage -> investigation -> tool calls), not the answer quality.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_OUT = PROJECT_ROOT / "results" / "week7_agent_traces.json"
EXPERIMENT = "cybersoc-agents"

ALERT = {
    "alert_id": "lab-5760",
    "severity": 10,
    "rule_id": "5760",
    "rule_desc": "sshd: authentication failed.",
    "hostname": "victime-ubuntu",
    "src_ip": "192.168.56.20",
    "dst_ip": "192.168.56.11",
    "user": "root",
    "mitre_technique": "T1110.001",
}


class TracingToolBox:
    """Transparent wrapper adding one span per tool call."""

    def __init__(self, inner: Any, tracer: Any) -> None:
        self._inner = inner
        self._tracer = tracer
        self.calls: list[str] = []

    def names(self) -> list[str]:
        return self._inner.names()

    def describe(self) -> list[dict[str, Any]]:
        return self._inner.describe()

    def call(self, name: str, args: dict | None = None) -> Any:
        self.calls.append(name)
        with self._tracer.span("tool.call", tool=name, args=args or {}) as span:
            result = self._inner.call(name, args)
            ok = getattr(result, "ok", None)
            span["ok"] = ok if ok is not None else "unknown"
            span["error"] = str(getattr(result, "error", "") or "")
        return result


def run_trace(mlflow_export: bool = False) -> dict[str, Any]:
    """Run triage then investigation, recording every step."""
    from cybersoc.agents.investigation import RulePlanner, investigate
    from cybersoc.agents.mocks import StubTriageLLM
    from cybersoc.agents.schemas import Alert
    from cybersoc.agents.tools import MockToolBox
    from cybersoc.agents.triage import run_triage
    from cybersoc.llmops.tracing import Tracer

    tracer = Tracer(enabled=True, mlflow_export=mlflow_export)
    alert = Alert(**ALERT)
    llm = StubTriageLLM()

    # One root span keeps triage and investigation in a single MLflow trace
    # instead of two unrelated ones.
    with tracer.span("agent.run", alert_id=alert.alert_id, model=llm.name) as run_span:
        with tracer.span("agent.triage", alert_id=alert.alert_id, model=llm.name) as span:
            triage = run_triage(alert.model_dump(), llm)
            span["category"] = triage.result.category if triage.result else "unknown"
            span["severity"] = triage.result.severity if triage.result else "unknown"

        toolbox = TracingToolBox(MockToolBox(), tracer)
        with tracer.span("agent.investigation", alert_id=alert.alert_id) as span:
            outcome = investigate(
                alert,
                triage.result.model_dump() if triage.result else None,
                toolbox,
                RulePlanner(),
            )
            span["iterations"] = outcome.iterations
            span["stop_reason"] = outcome.stop_reason
            span["tool_calls"] = len(toolbox.calls)
            span["evidence"] = len(outcome.evidence)

        run_span["category"] = triage.result.category if triage.result else "unknown"
        run_span["stop_reason"] = outcome.stop_reason

    return {
        "alert_id": alert.alert_id,
        "triage": {
            "category": triage.result.category if triage.result else None,
            "severity": triage.result.severity if triage.result else None,
            "mitre": triage.result.mitre if triage.result else None,
        },
        "investigation": {
            "iterations": outcome.iterations,
            "stop_reason": outcome.stop_reason,
            "findings": outcome.findings,
        },
        "trace": tracer.to_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Trace one agent execution.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--mlflow", action="store_true", help="also send the trace to MLflow")
    args = parser.parse_args(argv)

    if args.mlflow:
        import mlflow

        from cybersoc.config import get_settings

        uri = get_settings().mlflow_tracking_uri
        if uri.startswith("sqlite:///"):
            Path(uri.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment(EXPERIMENT)
        with mlflow.start_run(run_name="agent-trace"):
            result = run_trace(mlflow_export=True)
            result["tracking"] = {"tracking_uri": uri, "experiment": EXPERIMENT}
    else:
        result = run_trace()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(f"alert {result['alert_id']} -> {result['triage']['category']} "
          f"({result['triage']['severity']})")
    print(f"investigation : {result['investigation']['stop_reason']}, "
          f"{result['investigation']['iterations']} iterations")
    print(f"span          : {result['trace']['span_count']} spans, "
          f"{result['trace']['total_ms']:.1f} ms au total")
    for span in sorted(result["trace"]["spans"], key=lambda s: s["seq"]):
        indent = "  " * span["depth"]
        print(f"{indent}- {span['name']:<22} {span['duration_ms']:>7.2f} ms")
    print(f"trace         : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

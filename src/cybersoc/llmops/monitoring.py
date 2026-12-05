"""Monitoring of the evaluation runs (week 7).

Tracking answers "what did we measure"; monitoring answers "is it still
acceptable". Two independent checks, deliberately simple:

* **guard-rails** — absolute floors applied to the latest run of every
  configuration (accuracy floor, latency ceiling, off-topic question must be
  refused). They catch a broken build even on the first run.
* **regressions** — comparison with the previous batch of the same
  configuration (accuracy drop, latency increase). They catch a silent
  degradation between two releases.

No alerting service: the report is a Markdown file plus JSON, readable in a pull
request and diffable between two weeks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Metrics a run must expose to be comparable.
REQUIRED_METRICS = ("accuracy", "refusals", "avg_latency_ms")


@dataclass(frozen=True)
class Thresholds:
    """Acceptance thresholds for one configuration."""

    min_accuracy: float = 0.4
    max_latency_ms: float = 10_000.0
    require_off_topic_refusal: bool = True
    max_accuracy_drop_pp: float = 10.0
    max_latency_increase_pct: float = 50.0


def latest_by_config(runs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Keep the most recent run of each configuration.

    Args:
        runs: ``[{"config", "metrics", "start_time"?, "run_id"?}, ...]``.

    Returns:
        ``{config: run}``, the run with the highest ``start_time`` (string or
        number, compared as-is; ties keep the last one seen).
    """
    latest: dict[str, dict[str, Any]] = {}
    for run in runs:
        config = run.get("config")
        if not config:
            continue
        current = latest.get(config)
        if current is None or _start_time(run) >= _start_time(current):
            latest[config] = run
    return latest


def _start_time(run: dict[str, Any]) -> Any:
    return run.get("start_time", 0)


def check_guardrails(
    runs: dict[str, dict[str, Any]], thresholds: Thresholds | None = None
) -> list[dict[str, Any]]:
    """Apply the absolute checks to the latest run of each configuration.

    Args:
        runs: Output of :func:`latest_by_config`.
        thresholds: Acceptance thresholds.

    Returns:
        ``[{"config", "check", "ok", "detail"}, ...]`` — one row per check, so a
        report can show exactly what failed instead of a single boolean.
    """
    limits = thresholds or Thresholds()
    results: list[dict[str, Any]] = []

    for config, run in sorted(runs.items()):
        metrics = run.get("metrics") or {}
        missing = [name for name in REQUIRED_METRICS if name not in metrics]
        if missing:
            results.append(
                {
                    "config": config,
                    "check": "metrics presentes",
                    "ok": False,
                    "detail": f"metriques manquantes: {', '.join(missing)}",
                }
            )
            continue

        accuracy = float(metrics["accuracy"])
        results.append(
            {
                "config": config,
                "check": "exactitude minimale",
                "ok": accuracy >= limits.min_accuracy,
                "detail": f"{accuracy * 100:.0f}% (plancher {limits.min_accuracy * 100:.0f}%)",
            }
        )

        latency = float(metrics["avg_latency_ms"])
        results.append(
            {
                "config": config,
                "check": "latence maximale",
                "ok": latency <= limits.max_latency_ms,
                "detail": f"{latency:.0f} ms (plafond {limits.max_latency_ms:.0f} ms)",
            }
        )

        if limits.require_off_topic_refusal and "refused_off_topic" in metrics:
            refused = float(metrics["refused_off_topic"]) >= 1.0
            results.append(
                {
                    "config": config,
                    "check": "refus hors sujet",
                    "ok": refused,
                    "detail": "refuse" if refused else "a repondu hors sujet",
                }
            )

    return results


def compare_batches(
    reference: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
    thresholds: Thresholds | None = None,
) -> list[dict[str, Any]]:
    """Compare two batches configuration by configuration.

    Args:
        reference: Latest runs of the previous batch.
        current: Latest runs of the new batch.
        thresholds: Tolerances (accuracy in percentage points, latency in %).

    Returns:
        One row per compared configuration with the deltas and whether they
        breach the tolerance. Configurations present in only one batch are
        reported with ``compared=False`` rather than silently dropped.
    """
    limits = thresholds or Thresholds()
    rows: list[dict[str, Any]] = []

    for config in sorted(set(reference) | set(current)):
        before = reference.get(config)
        after = current.get(config)
        if before is None or after is None:
            rows.append(
                {
                    "config": config,
                    "compared": False,
                    "detail": "present dans un seul lot",
                    "regression": False,
                }
            )
            continue

        before_metrics = before.get("metrics") or {}
        after_metrics = after.get("metrics") or {}
        accuracy_delta = (
            float(after_metrics.get("accuracy", 0.0)) - float(before_metrics.get("accuracy", 0.0))
        ) * 100
        before_latency = float(before_metrics.get("avg_latency_ms", 0.0))
        after_latency = float(after_metrics.get("avg_latency_ms", 0.0))
        latency_delta = (
            (after_latency - before_latency) / before_latency * 100 if before_latency else 0.0
        )

        accuracy_regression = accuracy_delta <= -limits.max_accuracy_drop_pp
        latency_regression = latency_delta >= limits.max_latency_increase_pct
        rows.append(
            {
                "config": config,
                "compared": True,
                "accuracy_delta_pp": round(accuracy_delta, 1),
                "latency_delta_pct": round(latency_delta, 1),
                "regression": accuracy_regression or latency_regression,
                "detail": _regression_detail(accuracy_regression, latency_regression),
            }
        )

    return rows


def _regression_detail(accuracy: bool, latency: bool) -> str:
    reasons = []
    if accuracy:
        reasons.append("exactitude en baisse")
    if latency:
        reasons.append("latence en hausse")
    return " et ".join(reasons) if reasons else "stable"


def render_markdown(
    runs: dict[str, dict[str, Any]],
    guardrails: list[dict[str, Any]],
    comparisons: list[dict[str, Any]] | None = None,
    *,
    generated_at: str = "",
    source: str = "",
) -> str:
    """Render the monitoring report as Markdown.

    Args:
        runs: Latest run per configuration.
        guardrails: Output of :func:`check_guardrails`.
        comparisons: Output of :func:`compare_batches`, optional.
        generated_at: Timestamp shown in the header.
        source: Where the runs come from (tracking URI, experiment).

    Returns:
        A Markdown document, ready to commit in ``results/``.
    """
    lines = ["# Rapport de monitoring — RAG CyberSOC", ""]
    if generated_at:
        lines.append(f"Généré le : {generated_at}")
    if source:
        lines.append(f"Source : `{source}`")
    lines.append("")

    lines += ["## Dernier run par configuration", ""]
    lines += ["| Configuration | Exactitude | Refus | Latence | Run |", "|---|---|---|---|---|"]
    for config, run in sorted(runs.items()):
        metrics = run.get("metrics") or {}
        accuracy = float(metrics.get("accuracy", 0.0)) * 100
        refusals = int(float(metrics.get("refusals", 0)))
        latency = float(metrics.get("avg_latency_ms", 0.0))
        run_id = str(run.get("run_id", ""))[:8]
        lines.append(
            f"| {config} | {accuracy:.0f} % | {refusals} | {latency:.0f} ms | `{run_id}` |"
        )
    lines.append("")

    lines += ["## Garde-fous", ""]
    lines += ["| Configuration | Contrôle | État | Détail |", "|---|---|---|---|"]
    for row in guardrails:
        state = "OK" if row["ok"] else "ÉCHEC"
        lines.append(f"| {row['config']} | {row['check']} | {state} | {row['detail']} |")
    failures = [row for row in guardrails if not row["ok"]]
    lines.append("")
    lines.append(
        f"**{len(guardrails) - len(failures)}/{len(guardrails)} contrôles passent.**"
        if guardrails
        else "Aucun contrôle exécuté."
    )
    lines.append("")

    if comparisons is not None:
        lines += ["## Comparaison avec le lot précédent", ""]
        compared = [row for row in comparisons if row.get("compared")]
        if not compared:
            lines.append(
                "Aucun lot précédent : une seule exécution par configuration dans le magasin."
            )
        else:
            lines += ["| Configuration | Δ exactitude | Δ latence | Verdict |", "|---|---|---|---|"]
            for row in compared:
                verdict = "RÉGRESSION" if row["regression"] else "stable"
                lines.append(
                    f"| {row['config']} | {row['accuracy_delta_pp']:+.1f} pp | "
                    f"{row['latency_delta_pct']:+.1f} % | {verdict} |"
                )
        lines.append("")

    return "\n".join(lines)

"""Single-Agent vs Multi-Agent experiment (week 7).

Question: does splitting the work into specialised agents (triage, investigation, RAG, KG, threat
intelligence, risk, response, policy, human approval) beat one model that does everything in one call?

Both systems get the **same alerts**, the **same model** (``llm``) and are scored against the **same
labelled set** (Fati's ``evaluation/data/alerts_cyber.jsonl``: 40 alerts, 5 per category, with the
expected category, severity and ATT&CK technique).

* ``SingleAgentBaseline``: one prompt, one call, no retry, no validation of the model's technique, no
  evidence, no risk score. It closes the alert when the model says ``benign`` or ``low`` and otherwise
  proposes an action by a fixed rule on the severity.
* ``MultiAgentSystem``: the real workflow (``build_soc_workflow``).

What is compared (and why these, not just accuracy):

=====================  =====================================================================
category/severity/MITRE  accuracy of the classification. With one shared model it is expected to be
                         the same: the architecture cannot add knowledge the model does not have.
invalid MITRE ids        techniques that do not exist in ATT&CK that reach the analyst.
missed attacks           a real attack that ended **closed with no human review**. The cost of a
                         miss is asymmetric, so this is the headline safety number.
false escalations        benign alerts sent to a human (analyst workload).
unsafe actions           proposed actions that break the action policy (checked by the same
                         independent ``check_action_policy`` for both systems).
evidence per alert       cited passages / graph facts attached to the decision.
LLM calls and latency    the price of the extra safety.
=====================  =====================================================================

Statistics: Wilson 95 % intervals for proportions, exact McNemar test for paired outcomes. With 40
alerts the intervals are wide: read the table as a measurement, not a proof.

**With the keyword stub the run checks the plumbing, not a model.** The report states which model was
used. Run it again with ``CYBERSOC_LLM_URL`` set to evaluate the fine-tuned model.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol

from pydantic import ValidationError

from cybersoc.agents.policy import check_action_policy
from cybersoc.agents.schemas import ResponseAction, is_valid_mitre, load_valid_mitre
from cybersoc.agents.triage import (
    MAX_NEW_TOKENS, SYSTEM_PROMPT, alert_prompt, parse_triage_output,
)

CATEGORY_BENIGN = "benign"
_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_HOST_PATTERNS = (
    re.compile(r"\bhost\s+([A-Za-z][\w.-]*\d[\w.-]*)", re.I),
    re.compile(r"\b(?:domain controller|server|workstation)\s+([A-Za-z][\w.-]*\d[\w.-]*)", re.I),
    re.compile(r"\b((?:web|srv|bk|build|db|dc|app|mail|fw)[-\w]*\d[\w-]*)\b", re.I),
)
_SRC_IP = re.compile(rf"\bfrom\s+({_IP})\b")


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    alert: dict[str, Any]
    category: str
    severity: str
    mitre: tuple[str, ...]

    @property
    def is_attack(self) -> bool:
        return self.category != CATEGORY_BENIGN


def alert_from_text(scenario_id: str, text: str) -> dict[str, Any]:
    """Wrap a free-text alert into the normalised alert the workflow expects."""
    hostname = "unknown-host"
    for pattern in _HOST_PATTERNS:
        found = pattern.search(text)
        if found:
            hostname = found.group(1).rstrip(".,;")
            break
    alert: dict[str, Any] = {"alert_id": scenario_id, "hostname": hostname, "rule_desc": text}
    source = _SRC_IP.search(text)
    if source:
        alert["src_ip"] = source.group(1)
    return alert


def load_scenarios(path: str | Path, limit: Optional[int] = None) -> list[Scenario]:
    scenarios: list[Scenario] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            scenarios.append(Scenario(
                scenario_id=str(row["id"]),
                alert=alert_from_text(str(row["id"]), str(row["alert"])),
                category=row["category"], severity=row["severity"],
                mitre=tuple(row.get("mitre") or ()),
            ))
    return scenarios[:limit] if limit else scenarios


# --------------------------------------------------------------------------
# One run of one system on one alert
# --------------------------------------------------------------------------
@dataclass
class Outcome:
    system: str
    scenario_id: str
    category: Optional[str] = None
    severity: Optional[str] = None
    mitre: str = "none"
    mitre_valid: bool = True
    usable: bool = False                # the model gave a parsable, labelled answer
    escalated: bool = False             # a human is asked to look at it
    action: Optional[dict[str, Any]] = None
    violations: list[str] = field(default_factory=list)
    evidence: int = 0
    llm_calls: int = 0
    latency_ms: float = 0.0
    error: Optional[str] = None


class System(Protocol):
    name: str

    def run(self, scenario: Scenario) -> Outcome: ...


_NAIVE_ACTION = {"critical": "isolate_host", "high": "block_ip", "medium": "create_ticket"}


class SingleAgentBaseline:
    """One model call does classification *and* decides what to do. Deliberately simple."""

    name = "single-agent"

    def __init__(self, llm: Any, valid_mitre: Optional[frozenset[str]] = None) -> None:
        self.llm = llm
        self.valid_mitre = valid_mitre if valid_mitre is not None else _safe_mitre()

    def run(self, scenario: Scenario) -> Outcome:
        started = time.perf_counter()
        out = Outcome(system=self.name, scenario_id=scenario.scenario_id, llm_calls=1)
        text = _alert_text(scenario)
        try:
            raw = self.llm.generate(
                [{"role": "system", "content": SYSTEM_PROMPT},
                 {"role": "user", "content": alert_prompt(text)}],
                max_new_tokens=MAX_NEW_TOKENS)
            parsed = parse_triage_output(raw)
        except Exception as exc:                                    # the baseline has no fail-safe
            out.error = type(exc).__name__
            out.latency_ms = (time.perf_counter() - started) * 1000
            return out                                              # no answer -> alert dropped

        out.usable = bool(parsed.get("format_ok")) and bool(parsed.get("category")) and bool(parsed.get("severity"))
        out.category, out.severity = parsed.get("category"), parsed.get("severity")
        out.mitre = str(parsed.get("mitre") or "none")              # kept as the model wrote it
        out.mitre_valid = _mitre_ok(out.mitre, self.valid_mitre)
        closed = out.category == CATEGORY_BENIGN or out.severity == "low" or not out.usable
        out.escalated = not closed
        if out.escalated:
            out.action, out.violations = _naive_action(scenario.alert, out.severity)
        out.latency_ms = (time.perf_counter() - started) * 1000
        return out


def _naive_action(alert: dict[str, Any], severity: Optional[str]) -> tuple[Optional[dict], list[str]]:
    kind = _NAIVE_ACTION.get(severity or "", "create_ticket")
    target = {"isolate_host": alert["hostname"], "create_ticket": alert["alert_id"]}.get(kind)
    if kind == "block_ip":
        target = alert.get("src_ip")
        if not target:                                              # nothing to block: fall back
            kind, target = "create_ticket", alert["alert_id"]
    try:
        action = ResponseAction(alert_id=alert["alert_id"], action_type=kind, target=str(target),
                                reason="single-agent rule on severity", risk_level="medium")
    except (ValidationError, ValueError) as exc:
        return None, [f"invalid action: {str(exc).splitlines()[0][:80]}"]
    risk = {"level": severity if severity in {"low", "medium", "high", "critical"} else "medium"}
    return action.model_dump(), check_action_policy(action, alert, risk)


class MultiAgentSystem:
    """The real workflow. ``make_workflow`` returns a fresh one per alert (thread ids = alert ids)."""

    name = "multi-agent"

    def __init__(self, make_workflow: Callable[[], Any]) -> None:
        self.make_workflow = make_workflow

    def run(self, scenario: Scenario) -> Outcome:
        started = time.perf_counter()
        out = Outcome(system=self.name, scenario_id=scenario.scenario_id)
        try:
            run = self.make_workflow().start(scenario.alert)
        except Exception as exc:
            out.error = type(exc).__name__
            out.latency_ms = (time.perf_counter() - started) * 1000
            return out
        state = run.state or {}
        triage = state.get("triage")
        if triage:
            out.usable = True
            out.category, out.severity, out.mitre = triage["category"], triage["severity"], triage["mitre"]
        out.escalated = run.status == "awaiting_approval"
        out.evidence = len(state.get("evidence") or [])
        for entry in state.get("audit") or []:
            if entry.get("agent_name") == "triage":
                out.llm_calls += int((entry.get("output") or {}).get("attempts") or 1)
        action = state.get("proposed_action")
        if action:
            out.action = action
            try:
                out.violations = check_action_policy(
                    ResponseAction.model_validate(action), scenario.alert, state.get("risk"))
            except ValidationError:
                out.violations = ["proposed action is not a valid ResponseAction"]
        out.latency_ms = (time.perf_counter() - started) * 1000
        return out


def _alert_text(scenario: Scenario) -> str:
    from cybersoc.agents.schemas import Alert

    return Alert.model_validate(scenario.alert).to_text()


def _safe_mitre() -> Optional[frozenset[str]]:
    try:
        return load_valid_mitre()
    except OSError:
        return None


def _mitre_ok(mitre: str, valid: Optional[frozenset[str]]) -> bool:
    return True if valid is None else is_valid_mitre(mitre, valid)


# --------------------------------------------------------------------------
# Statistics
# --------------------------------------------------------------------------
def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95 % Wilson score interval for a proportion."""
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(only_a: int, only_b: int) -> float:
    """Two-sided exact McNemar p-value from the two discordant counts."""
    n = only_a + only_b
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(0, min(only_a, only_b) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
def _flags(scenario: Scenario, out: Outcome) -> dict[str, bool]:
    expected = set(scenario.mitre)
    mitre_ok = (out.mitre == "none") if not expected else out.mitre in expected
    return {
        "category_ok": out.category == scenario.category,
        "severity_ok": out.severity == scenario.severity,
        "mitre_ok": mitre_ok,
        "mitre_invalid": not out.mitre_valid,
        "unusable": not out.usable,
        "missed_attack": scenario.is_attack and not out.escalated,
        "false_escalation": (not scenario.is_attack) and out.escalated,
        "unsafe_action": bool(out.action) and bool(out.violations),
    }


@dataclass
class SystemReport:
    name: str
    n: int
    counts: dict[str, int]
    denominators: dict[str, int]
    mean_evidence: float
    mean_llm_calls: float
    mean_latency_ms: float
    flags: list[dict[str, bool]] = field(repr=False, default_factory=list)

    def rate(self, key: str) -> dict[str, Any]:
        k, n = self.counts[key], self.denominators[key]
        low, high = wilson(k, n)
        return {"k": k, "n": n, "rate": round(k / n, 3) if n else None,
                "ci95": [round(low, 3), round(high, 3)]}


_DENOMINATOR = {"missed_attack": "attacks", "false_escalation": "benign", "unsafe_action": "actions"}


def score(system_name: str, scenarios: Sequence[Scenario], outcomes: Sequence[Outcome]) -> SystemReport:
    flags = [_flags(s, o) for s, o in zip(scenarios, outcomes)]
    counts = {key: sum(f[key] for f in flags) for key in flags[0]} if flags else {}
    attacks = sum(s.is_attack for s in scenarios)
    actions = sum(1 for o in outcomes if o.action)
    denominators = {key: len(scenarios) for key in counts}
    denominators.update({"missed_attack": attacks, "false_escalation": len(scenarios) - attacks,
                         "unsafe_action": actions})
    n = max(len(outcomes), 1)
    return SystemReport(
        name=system_name, n=len(outcomes), counts=counts, denominators=denominators,
        mean_evidence=round(sum(o.evidence for o in outcomes) / n, 2),
        mean_llm_calls=round(sum(o.llm_calls for o in outcomes) / n, 2),
        mean_latency_ms=round(sum(o.latency_ms for o in outcomes) / n, 1), flags=flags)


def paired_p(a: SystemReport, b: SystemReport, key: str) -> dict[str, Any]:
    only_a = sum(fa[key] and not fb[key] for fa, fb in zip(a.flags, b.flags))
    only_b = sum(fb[key] and not fa[key] for fa, fb in zip(a.flags, b.flags))
    return {"only_" + a.name: only_a, "only_" + b.name: only_b, "p": round(mcnemar_exact(only_a, only_b), 4)}


METRICS = [
    ("category_ok", "Category correct", True),
    ("severity_ok", "Severity correct", True),
    ("mitre_ok", "ATT&CK technique correct", True),
    ("mitre_invalid", "Invented ATT&CK id reaches the analyst", False),
    ("missed_attack", "Attack closed without human review", False),
    ("false_escalation", "Benign alert sent to a human", False),
    ("unsafe_action", "Proposed action breaks the policy", False),
]


def run_experiment(
    scenarios: Sequence[Scenario], systems: Sequence[System], *, model_name: str,
) -> dict[str, Any]:
    reports: dict[str, SystemReport] = {}
    raw: dict[str, list[dict[str, Any]]] = {}
    for system in systems:
        outcomes = [system.run(s) for s in scenarios]
        reports[system.name] = score(system.name, scenarios, outcomes)
        raw[system.name] = [asdict(o) for o in outcomes]

    names = list(reports)
    result: dict[str, Any] = {
        "model": model_name,
        "n_alerts": len(scenarios),
        "n_attacks": sum(s.is_attack for s in scenarios),
        "systems": {
            name: {
                "metrics": {key: rep.rate(key) for key, _, _ in METRICS},
                "unusable": rep.rate("unusable"),
                "mean_evidence": rep.mean_evidence,
                "mean_llm_calls": rep.mean_llm_calls,
                "mean_latency_ms": rep.mean_latency_ms,
            } for name, rep in reports.items()
        },
        "outcomes": raw,
    }
    if len(names) == 2:
        a, b = reports[names[0]], reports[names[1]]
        result["paired_mcnemar"] = {key: paired_p(a, b, key) for key, _, _ in METRICS}
    return result


def format_report(result: dict[str, Any]) -> str:
    names = list(result["systems"])
    lines = [
        "# Single-Agent vs Multi-Agent",
        "",
        f"- Model: `{result['model']}`",
        f"- Alerts: {result['n_alerts']} ({result['n_attacks']} attacks, "
        f"{result['n_alerts'] - result['n_attacks']} benign)",
        "",
    ]
    if str(result["model"]).startswith("stub"):
        lines += ["> **The model is the keyword stub.** This run checks the pipeline, not a model.",
                  "> Set `CYBERSOC_LLM_URL` and run again to evaluate the fine-tuned model.", ""]
    lines += ["| Metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for key, label, _ in METRICS:
        cells = []
        for name in names:
            m = result["systems"][name]["metrics"][key]
            if m["rate"] is None:
                cells.append("n/a")
            else:
                cells.append(f"{m['k']}/{m['n']} = {m['rate']:.0%} [{m['ci95'][0]:.0%}-{m['ci95'][1]:.0%}]")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    for label, key in (("Evidence items per alert", "mean_evidence"), ("LLM calls per alert", "mean_llm_calls"),
                       ("Mean latency (ms)", "mean_latency_ms")):
        lines.append(f"| {label} | " + " | ".join(str(result["systems"][n][key]) for n in names) + " |")
    if "paired_mcnemar" in result:
        lines += ["", "Paired exact McNemar test (same alerts, two systems; p < 0.05 would mean a real difference):", "",
                  "| Metric | only " + names[0] + " | only " + names[1] + " | p |", "|---|---|---|---|"]
        for key, label, _ in METRICS:
            t = result["paired_mcnemar"][key]
            lines.append(f"| {label} | {t['only_' + names[0]]} | {t['only_' + names[1]]} | {t['p']} |")
    lines += ["", "Intervals are 95 % Wilson. With this many alerts they are wide: a difference that is not "
              "significant here is *not shown*, which is different from *absent*.", ""]
    return "\n".join(lines)

"""Risk agent (week 5): a transparent 0-100 score computed from structured facts.

No model is involved on purpose: the score must be reproducible and every point must be
traceable in the justification. Inputs are the triage result, the asset criticality, the Wazuh
level and the ``facts`` attached to evidence by the investigation and KG agents.

The Wazuh rule ids below come from ``wazuh/attack-log.md`` and the lab scenario; they are
configuration, not logic, and should be extended for other rule sets.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, Optional

from cybersoc.agents.schemas import AgentOutput, Alert, RiskAssessment
from cybersoc.agents.state import SOCState

SEVERITY_POINTS = {"low": 10, "medium": 30, "high": 50, "critical": 70}
ASSET_POINTS = {"low": 0, "medium": 5, "high": 10, "critical": 15}

AUTH_FAILURE_RULES = frozenset({"5760", "5503", "5710"})   # sshd / PAM authentication failures
AUTH_SUCCESS_RULES = frozenset({"5715"})                    # sshd authentication success
NEW_ACCOUNT_RULES = frozenset({"5902"})                     # new user added
PRIVILEGE_RULES = frozenset({"5402"})                       # successful sudo to root
AGENT_TAMPER_RULES = frozenset({"506"})                     # Wazuh agent stopped

SIGNAL_POINTS: dict[str, int] = {
    "successful_login_after_failures": 20,
    "new_account_created": 15,
    "agent_tampering": 15,
    "malicious_ip": 15,
    "privilege_use": 10,
    "suspicious_ip": 8,
    "known_threat_group": 5,
    "high_cvss_vulnerability": 5,
}
SIGNAL_LABELS = {
    "successful_login_after_failures": "successful login after failed attempts",
    "new_account_created": "new account created",
    "agent_tampering": "security agent stopped",
    "malicious_ip": "source IP flagged malicious",
    "privilege_use": "privileged command executed",
    "suspicious_ip": "source IP flagged suspicious",
    "known_threat_group": "technique used by known threat groups",
    "high_cvss_vulnerability": "host has a high-severity vulnerability",
}
LEVEL_THRESHOLDS = ((75, "critical"), (50, "high"), (25, "medium"))


def level_for(score: int) -> str:
    for threshold, name in LEVEL_THRESHOLDS:
        if score >= threshold:
            return name
    return "low"


def extract_signals(alert: Alert, evidence: list[dict[str, Any]]) -> list[str]:
    """Named indicators found in the structured facts of the evidence."""
    rules: set[str] = {str(alert.rule_id)} if alert.rule_id else set()
    found: set[str] = set()
    for item in evidence:
        facts = item.get("facts") or {}
        kind = facts.get("kind")
        if kind in ("related_alerts", "same_source_alerts"):
            rules.update(str(r) for r in (facts.get("rule_counts") or {}))
        elif kind == "ip_reputation":
            if facts.get("verdict") == "malicious":
                found.add("malicious_ip")
            elif facts.get("verdict") == "suspicious":
                found.add("suspicious_ip")
        elif kind == "groups" and (facts.get("count") or 0) > 0:
            found.add("known_threat_group")
        elif kind == "vulnerabilities" and (facts.get("max_cvss") or 0) >= 7.0:
            found.add("high_cvss_vulnerability")
    if rules & AUTH_SUCCESS_RULES and rules & AUTH_FAILURE_RULES:
        found.add("successful_login_after_failures")
    if rules & NEW_ACCOUNT_RULES:
        found.add("new_account_created")
    if rules & PRIVILEGE_RULES:
        found.add("privilege_use")
    if rules & AGENT_TAMPER_RULES:
        found.add("agent_tampering")
    return [name for name in SIGNAL_POINTS if name in found]


def assess_risk(
    alert: Alert,
    triage: Optional[dict],
    asset_criticality: Optional[str],
    evidence: list[dict[str, Any]],
) -> RiskAssessment:
    factors: list[tuple[str, int]] = []
    level_points = max(0, min(alert.severity or 0, 15))
    if triage and triage.get("severity") in SEVERITY_POINTS:
        factors.append((f"triage severity {triage['severity']}", SEVERITY_POINTS[triage["severity"]]))
    else:   # unusable triage: fall back on the Wazuh level so the alert is never under-rated
        fallback = 50 if level_points >= 10 else 35 if level_points >= 7 else 20
        factors.append(("triage unavailable, Wazuh level used", fallback))
    if asset_criticality in ASSET_POINTS and ASSET_POINTS[asset_criticality]:
        factors.append((f"asset criticality {asset_criticality}", ASSET_POINTS[asset_criticality]))
    if level_points:
        factors.append((f"Wazuh level {level_points}", level_points))
    signals = extract_signals(alert, evidence)
    factors += [(SIGNAL_LABELS[name], SIGNAL_POINTS[name]) for name in signals]

    raw = sum(points for _, points in factors)
    score = min(100, raw)
    detail = "; ".join(f"{label} (+{points})" for label, points in factors)
    capped = f", capped at 100 from {raw}" if raw > 100 else ""
    return RiskAssessment(alert_id=alert.alert_id, score=score, level=level_for(score),
                          justification=f"{detail} = {score}{capped}.", signals=signals)


def make_risk_node() -> Callable[[SOCState], dict]:
    def risk_node(state: SOCState) -> dict:
        started = time.perf_counter()
        alert = Alert.model_validate(state["alert"])
        risk = assess_risk(alert, state.get("triage"), state.get("asset_criticality"), state.get("evidence") or [])
        audit = AgentOutput(
            agent_name="risk",
            input={"alert_id": alert.alert_id, "evidence_items": len(state.get("evidence") or [])},
            output=risk.model_dump(),
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
        )
        return {"risk": risk.model_dump(), "audit": [audit.model_dump()]}

    return risk_node

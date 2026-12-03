"""Mocked tools and a stand-in model, so the agents can be built and tested without
a GPU, a Neo4j server or a vector index (week 2).

Each mock is replaced later by the real module:

* ``get_asset_criticality`` -> Neo4j, ``Host.criticality`` (docs/kg_schema.md)
* ``StubTriageLLM``         -> Fati's fine-tuned model served over HTTP (week 7)
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

# --------------------------------------------------------------------------
# Mocked tool: asset criticality (Host.criticality in the knowledge graph)
# --------------------------------------------------------------------------
MOCK_ASSET_CRITICALITY = {
    "victime-ubuntu": "medium",   # Wazuh lab victim
    "web-01": "high",
    "srv-db01": "critical",
    "DC01": "critical",
}
DEFAULT_ASSET_CRITICALITY = "medium"


def get_asset_criticality(hostname: str) -> str:
    """Return low | medium | high | critical (vocabulary to confirm with Karima)."""
    return MOCK_ASSET_CRITICALITY.get(hostname, DEFAULT_ASSET_CRITICALITY)


# --------------------------------------------------------------------------
# Stand-in models (same interface as cybersoc.rag.pipeline.LLM)
# --------------------------------------------------------------------------
# (keywords, category, severity, mitre), checked in order, first match wins
_RULES: list[tuple[tuple[str, ...], str, str, str]] = [
    (("union select", "or 1=1", "sql injection", "sqli"), "sql_injection", "high", "T1190"),
    (("ransom", ".encrypted", ".locked", "shadow copies", "vssadmin"), "ransomware", "critical", "T1486"),
    (("phishing", "malicious attachment", "credential harvesting", "spoofed"), "phishing", "high", "T1566"),
    (("exfiltrat", "large outbound", "uploaded"), "data_exfiltration", "high", "T1041"),
    (("unique ports", "port scan", "portscan", "syn scan"), "port_scan", "medium", "T1046"),
    (("failed password", "failed login", "failed ssh", "authentication failed",
      "credential guessing", "brute", "eventid 4625"), "brute_force", "medium", "T1110"),
    (("new user added", "sudo", "privilege", "useradd", "admin group"), "privilege_escalation", "high", "T1548"),
]

_ALERT_RE = re.compile(r"Alert: (.*?)\nReturn ONLY", re.S)


def classify_by_rules(alert_text: str) -> dict:
    """Crude keyword classifier. It only exists to exercise the plumbing."""
    low = alert_text.lower()
    for keywords, category, severity, mitre in _RULES:
        hit = next((k for k in keywords if k in low), None)
        if hit:
            if category == "brute_force" and "successful" in low and "no successful" not in low:
                severity = "critical"
            return {"category": category, "severity": severity, "mitre": mitre,
                    "explanation": f"Matched the keyword '{hit}' in the alert."}
    return {"category": "benign", "severity": "low", "mitre": "none",
            "explanation": "No suspicious pattern found in the alert."}


class StubTriageLLM:
    """Deterministic rule-based replacement for the fine-tuned triage model."""

    name = "stub-triage"

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        for message in messages:
            found = _ALERT_RE.search(message.get("content", ""))
            if found:
                return json.dumps(classify_by_rules(found.group(1)))
        return json.dumps(classify_by_rules(""))


class ScriptedLLM:
    """Returns pre-written answers in order (the last one repeats). Used by the tests."""

    name = "scripted"

    def __init__(self, responses: Sequence[str]) -> None:
        self.responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    def generate(self, messages: Sequence[dict[str, str]], *, max_new_tokens: int) -> str:
        self.calls.append([dict(m) for m in messages])
        index = min(len(self.calls) - 1, len(self.responses) - 1)
        return self.responses[index]

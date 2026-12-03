"""Triage then investigation on the Wazuh lab alert, with mocked tools (no GPU, no Neo4j).

    python scripts/agents_investigation_demo.py
"""

from __future__ import annotations

from cybersoc.agents.investigation import RulePlanner, investigate
from cybersoc.agents.mocks import StubTriageLLM
from cybersoc.agents.schemas import Alert
from cybersoc.agents.tools import MockToolBox
from cybersoc.agents.triage import run_triage

LAB_ALERT = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5,
             "rule_id": "5760", "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu",
             "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}


def main() -> None:
    alert = Alert.model_validate(LAB_ALERT)
    print(f"Alert   : {alert.to_text()}")
    triage = run_triage(alert, StubTriageLLM())
    t = triage.result
    print(f"Triage  : {t.category} / {t.severity} / {t.mitre}  (asset: {triage.asset_criticality})\n")

    outcome = investigate(alert, t.model_dump(), MockToolBox(), RulePlanner())
    print("Audit trail")
    for entry in outcome.audit[:-1]:
        call = entry.tool_calls[0]
        print(f"  step {entry.input['step']}: {call['tool']:22} ok={call['ok']}  {entry.latency_ms} ms")
    print(f"  stop   : {outcome.stop_reason} after {outcome.iterations} tool call(s)\n")
    print("Findings")
    for finding in outcome.findings:
        print(f"  - {finding}")


if __name__ == "__main__":
    main()

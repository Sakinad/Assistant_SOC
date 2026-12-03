"""Run the triage agent without a GPU (stub model, mocked tools).

    python scripts/agents_triage_demo.py                      # Wazuh lab alerts
    python scripts/agents_triage_demo.py --jsonl evaluation/data/alerts_cyber.jsonl

With --jsonl the alerts are Fati's labelled free-text alerts and a small score table
is printed. With the stub model the scores only prove the plumbing works; once the
fine-tuned model is served over HTTP, the same command measures the real agent.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cybersoc.agents.mocks import StubTriageLLM
from cybersoc.agents.triage import classify_text, route_after_triage, run_triage

# Built from docs/api.md (first example) and wazuh/attack-log.md (rule ids and descriptions)
LAB_ALERTS = [
    {"alert_id": "lab-5760", "severity": 5, "rule_id": "5760", "rule_desc": "sshd: authentication failed.",
     "hostname": "victime-ubuntu", "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11", "user": "root",
     "mitre_technique": "T1110.001"},
    {"alert_id": "lab-5902", "severity": 8, "rule_id": "5902", "rule_desc": "New user added to the system.",
     "hostname": "victime-ubuntu", "dst_ip": "192.168.56.11", "mitre_technique": "T1136"},
    {"alert_id": "lab-5402", "severity": 3, "rule_id": "5402", "rule_desc": "Successful sudo to ROOT executed.",
     "hostname": "victime-ubuntu", "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1548"},
    {"alert_id": "lab-550", "severity": 7, "rule_id": "550", "rule_desc": "Integrity checksum changed.",
     "hostname": "victime-ubuntu", "dst_ip": "192.168.56.11", "mitre_technique": "T1565"},
    {"alert_id": "lab-506", "severity": 3, "rule_id": "506", "rule_desc": "Wazuh agent stopped.",
     "hostname": "victime-ubuntu", "dst_ip": "192.168.56.11", "mitre_technique": "T1562.001"},
]


def demo_lab(llm) -> None:
    print(f"{'alert':10} {'category':20} {'severity':9} {'mitre':8} {'asset':9} route")
    for alert in LAB_ALERTS:
        out = run_triage(alert, llm)
        if out.result is None:
            print(f"{alert['alert_id']:10} {'(unusable output)':20} -> investigate")
            continue
        r = out.result
        state = {"alert": alert, "triage": r.model_dump(), "asset_criticality": out.asset_criticality}
        print(f"{alert['alert_id']:10} {r.category:20} {r.severity:9} {r.mitre:8} "
              f"{str(out.asset_criticality):9} {route_after_triage(state)}")


def demo_jsonl(llm, path: str) -> None:
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    n = cat = sev = mit = unusable = corrected = 0
    for row in rows:
        out = classify_text(row["id"], row["alert"], llm)
        n += 1
        if out.result is None:
            unusable += 1
            continue
        gold_mitre = [row["mitre"]] if isinstance(row["mitre"], str) else row["mitre"]
        cat += out.result.category == row["category"]
        sev += out.result.severity == row["severity"]
        mit += out.result.mitre.split(".")[0] in gold_mitre
        corrected += "mitre_corrected_from" in out.audit.output
    print(f"{path}: n={n}  category={cat / n:.1%}  severity={sev / n:.1%}  mitre={mit / n:.1%}  "
          f"unusable={unusable}  mitre_corrected={corrected}  (model: {llm.name})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jsonl", help="Fati-format labelled alerts (id, alert, category, severity, mitre)")
    args = parser.parse_args()
    llm = StubTriageLLM()
    demo_jsonl(llm, args.jsonl) if args.jsonl else demo_lab(llm)


if __name__ == "__main__":
    main()

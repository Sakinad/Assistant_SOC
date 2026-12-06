"""Full workflow on the Wazuh lab alert, with every module mocked (no GPU, no index, no Neo4j).

    python scripts/agents_workflow_demo.py                       # analyst approves
    python scripts/agents_workflow_demo.py --decision rejected   # analyst rejects
    python scripts/agents_workflow_demo.py --decision none       # stop at the approval request

The graph pauses at the approval step exactly as it will behind the API and the dashboard.
"""

from __future__ import annotations

import argparse
import json

from cybersoc.agents.workflow import build_mock_workflow

LAB_ALERT = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5,
             "rule_id": "5760", "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu",
             "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--decision", choices=["approved", "rejected", "none"], default="approved")
    args = parser.parse_args()

    workflow = build_mock_workflow()
    run = workflow.start(LAB_ALERT)
    state = run.state
    print(f"1. Triage       : {state['triage']['category']} / {state['triage']['severity']} / {state['triage']['mitre']}")
    print(f"2. Evidence     : {len(state['evidence'])} items from "
          f"{sorted({e['origin'] for e in state['evidence']})}")
    print(f"3. Risk         : {state['risk']['level']} ({state['risk']['score']}/100)")
    print(f"   {state['risk']['justification']}")

    print(f"\n4. Status       : {run.status}")
    request = run.pending
    print("   Approval request sent to the analyst:")
    print("   " + json.dumps(request["proposed_action"], indent=2).replace("\n", "\n   "))

    if args.decision == "none":
        return
    decision = {"alert_id": LAB_ALERT["alert_id"], "decision": args.decision, "approver": "analyst1",
                "comment": "demo"}
    run = workflow.resume(LAB_ALERT["alert_id"], decision)
    state = run.state
    print(f"\n5. Decision     : {state['approval']} by analyst1")
    print(f"6. Execution    : {state['execution_result']['status']} (executed={state['execution_result']['executed']})")
    print(f"7. Audit trail  : {len(state['audit'])} entries -> "
          + " > ".join(dict.fromkeys(a['agent_name'] for a in state['audit'])))


if __name__ == "__main__":
    main()

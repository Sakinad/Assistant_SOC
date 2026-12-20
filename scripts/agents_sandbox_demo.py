"""Sandbox execution, undo and tamper detection on the Wazuh lab alert (everything simulated).

    python scripts/agents_sandbox_demo.py
    python scripts/agents_sandbox_demo.py --log-file /tmp/actions.jsonl   # also keep the log on disk
"""

from __future__ import annotations

import argparse
import copy

from cybersoc.agents.sandbox import ActionLog, SandboxExecutor
from cybersoc.agents.workflow import allowlist, build_mock_workflow

LAB_ALERT = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5,
             "rule_id": "5760", "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu",
             "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log-file", help="mirror the action log to this file (JSON lines)")
    args = parser.parse_args()

    executor = SandboxExecutor(ActionLog(args.log_file))
    workflow = build_mock_workflow(executor=executor, authorize=allowlist("analyst1", "lead"))
    alert_id = LAB_ALERT["alert_id"]

    run = workflow.start(LAB_ALERT)
    action, preview = run.pending["proposed_action"], run.pending["preview"]
    print(f"1. Proposed   : {action['action_type']} on {action['target']}  (risk {run.pending['risk']['level']})")
    print(f"   Preview    : {preview['effect']}  [reversible={preview['reversible']}]")
    print(f"   Sandbox    : {executor.snapshot()}\n")

    intern = workflow.resume(alert_id, {"alert_id": alert_id, "decision": "approved", "approver": "intern"})
    print(f"2. Unauthorized approver 'intern' -> approval = {intern.state['approval']}, "
          f"execution = {intern.state['execution_result']['status']}")
    print(f"   Sandbox    : {executor.snapshot()}\n")

    # same alert, fresh workflow (the first one ended with the rejection), same sandbox
    workflow = build_mock_workflow(executor=executor, authorize=allowlist("analyst1", "lead"))
    workflow.start(LAB_ALERT)
    done = workflow.resume(alert_id, {"alert_id": alert_id, "decision": "approved", "approver": "analyst1"})
    result = done.state["execution_result"]
    print(f"3. Analyst1 approves -> {result['status']} ({result['record_id']}): {result['effect']}")
    print(f"   Sandbox    : {executor.snapshot()}")

    undone = workflow.undo(alert_id, "lead", reason="demo: false positive")
    print(f"\n4. Lead undoes it -> {undone.status} ({undone.record_id}, undo of {undone.undo_of})")
    print(f"   Sandbox    : {executor.snapshot()}")

    print(f"\n5. Action log : {len(executor.log.entries)} entries, chain intact = {executor.log.verify()[0]}")
    forged = copy.deepcopy(executor.log.entries)
    forged[0]["record"]["target"] = "someone-else"
    tampered = ActionLog()
    tampered.entries = forged
    ok, bad = tampered.verify()
    print(f"   After editing entry 0 by hand: intact = {ok}, first bad entry = {bad}")


if __name__ == "__main__":
    main()

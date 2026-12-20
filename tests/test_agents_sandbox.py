import json

import pytest

from cybersoc.agents.policy import check_action_policy
from cybersoc.agents.sandbox import ActionLog, SandboxExecutor, UndoError
from cybersoc.agents.schemas import ResponseAction
from cybersoc.agents.workflow import allowlist, build_mock_workflow, make_execute_node

BASE_ID = "1794430113.2408712"
LAB = {"alert_id": BASE_ID, "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5, "rule_id": "5760",
       "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu", "src_ip": "192.168.56.20",
       "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}
RISK = {"level": "critical", "score": 95, "signals": ["successful_login_after_failures"]}


def action(kind="isolate_host", target="victime-ubuntu", **kw):
    base = dict(alert_id=BASE_ID, action_type=kind, target=target, reason="test", risk_level="high")
    base.update(kw)
    return ResponseAction(**base)


def live(kind="isolate_host", target="victime-ubuntu"):
    return action(kind, target, dry_run=False)


def decision(verdict="approved", approver="analyst1"):
    return {"alert_id": BASE_ID, "decision": verdict, "approver": approver, "comment": "ok"}


# ---- policy ---------------------------------------------------------------------------------------
def test_policy_accepts_the_expected_actions():
    assert check_action_policy(action(), LAB, RISK) == []
    assert check_action_policy(action("block_ip", "192.168.56.20"), LAB, RISK) == []
    assert check_action_policy(action("create_ticket", BASE_ID), LAB, {"level": "low"}) == []


def test_policy_refuses_a_well_formed_action_aimed_at_the_wrong_target():
    # valid schema, valid public IP, not protected: only the context rule can catch it
    wrong = action("block_ip", "8.8.8.8")
    assert any("must be the alert's src_ip" in v for v in check_action_policy(wrong, LAB, RISK))
    assert any("must be the alert's hostname" in v for v in check_action_policy(action("isolate_host", "web-01"), LAB, RISK))


def test_policy_refuses_the_attacked_machine_and_protected_targets():
    assert any("protected" in v for v in check_action_policy(action("block_ip", "192.168.56.11"), LAB, RISK))
    assert any("protected" in v for v in check_action_policy(action("block_ip", "192.168.56.10"),
                                                              {**LAB, "src_ip": "192.168.56.10"}, RISK))


def test_policy_binds_the_action_to_its_alert():
    assert any("different alert" in v for v in check_action_policy(action(alert_id="other"), LAB, RISK))
    assert any("not bound" in v for v in check_action_policy(action(alert_id=None), LAB, RISK))


@pytest.mark.parametrize("kind,target,level,ok", [
    ("isolate_host", "victime-ubuntu", "medium", False),
    ("isolate_host", "victime-ubuntu", "high", True),
    ("block_ip", "192.168.56.20", "low", False),
    ("block_ip", "192.168.56.20", "medium", True),
    ("collect_logs", "victime-ubuntu", "low", False),
])
def test_policy_needs_enough_risk(kind, target, level, ok):
    assert (check_action_policy(action(kind, target), LAB, {"level": level}) == []) is ok


def test_policy_without_a_risk_assessment_refuses():
    assert "no risk assessment" in check_action_policy(action(), LAB, None)


# ---- sandbox executor ---------------------------------------------------------------------------------
def test_applies_to_the_simulated_environment_only():
    box = SandboxExecutor()
    record = box.execute(live("block_ip", "192.168.56.20"), actor="analyst1")
    assert record.status == "applied" and record.environment == "sandbox" and record.reversible
    assert record.actor == "analyst1" and box.snapshot()["blocked_ips"] == ["192.168.56.20"]


def test_each_action_type_has_its_effect():
    box = SandboxExecutor()
    box.execute(live("isolate_host", "victime-ubuntu"))
    box.execute(live("disable_user", "root"))
    box.execute(live("create_ticket", BASE_ID))
    box.execute(live("collect_logs", "victime-ubuntu"))
    snap = box.snapshot()
    assert snap["isolated_hosts"] == ["victime-ubuntu"] and snap["disabled_users"] == ["root"]
    assert snap["tickets"] == {BASE_ID: "open"} and snap["log_collections"] == ["victime-ubuntu"]


def test_dry_run_changes_nothing():
    box = SandboxExecutor()
    record = box.execute(action("block_ip", "192.168.56.20"))        # dry_run defaults to True
    assert record.status == "dry_run" and box.snapshot()["blocked_ips"] == [] and not record.reversible


def test_executing_twice_is_harmless():
    box = SandboxExecutor()
    box.execute(live())
    again = box.execute(live())
    assert again.status == "already_applied" and not again.reversible
    assert box.snapshot()["isolated_hosts"] == ["victime-ubuntu"]


def test_undo_restores_the_previous_state_once():
    box = SandboxExecutor()
    applied = box.execute(live("block_ip", "192.168.56.20"))
    undone = box.undo(applied.record_id, "analyst2")
    assert undone.status == "undone" and undone.undo_of == applied.record_id and undone.actor == "analyst2"
    assert box.snapshot()["blocked_ips"] == []
    with pytest.raises(UndoError, match="already undone"):
        box.undo(applied.record_id, "analyst2")


def test_undo_refuses_what_cannot_be_undone():
    box = SandboxExecutor()
    logs = box.execute(live("collect_logs", "victime-ubuntu"))
    again = box.execute(live("collect_logs", "victime-ubuntu"))
    ghost = box.execute(live("isolate_host", "h1"))
    noop = box.execute(live("isolate_host", "h1"))
    for rid in (logs.record_id, noop.record_id, "exec-9999"):
        with pytest.raises(UndoError):
            box.undo(rid, "analyst1")
    assert ghost.reversible and again.status == "applied"


def test_undo_of_a_ticket_cancels_it():
    box = SandboxExecutor()
    record = box.execute(live("create_ticket", "t1"))
    box.undo(record.record_id, "analyst1")
    assert box.snapshot()["tickets"] == {"t1": "cancelled"}


def test_only_validated_actions_are_accepted():
    with pytest.raises(TypeError):
        SandboxExecutor().execute({"action_type": "block_ip", "target": "1.2.3.4"})


def test_describe_previews_the_effect():
    info = SandboxExecutor().describe(action("block_ip", "192.168.56.20"))
    assert "192.168.56.20" in info["effect"] and info["reversible"] and info["environment"] == "sandbox"
    assert SandboxExecutor().describe(action("collect_logs", "h"))["reversible"] is False


# ---- action log ------------------------------------------------------------------------------------------
def test_log_chain_is_verifiable_and_detects_tampering():
    box = SandboxExecutor()
    box.execute(live("block_ip", "192.168.56.20"))
    box.execute(live("isolate_host", "h1"))
    box.execute(live("create_ticket", "t1"))
    assert box.log.verify() == (True, None)
    box.log.entries[1]["record"]["target"] = "something-else"          # edit a middle entry
    assert box.log.verify() == (False, 1)


def test_deleting_a_middle_entry_is_detected():
    box = SandboxExecutor()
    for host in ("a", "b", "c"):
        box.execute(live("isolate_host", host))
    del box.log.entries[1]
    assert box.log.verify()[0] is False


def test_log_survives_a_restart_and_rebuilds_the_state(tmp_path):
    path = tmp_path / "actions.jsonl"
    box = SandboxExecutor(ActionLog(path))
    first = box.execute(live("block_ip", "192.168.56.20"))
    second = box.execute(live("isolate_host", "victime-ubuntu"))
    box.undo(first.record_id, "analyst1")

    restarted = SandboxExecutor.from_log(ActionLog(path))
    assert restarted.snapshot() == box.snapshot() == {
        "blocked_ips": [], "isolated_hosts": ["victime-ubuntu"], "disabled_users": [], "tickets": {}, "log_collections": []}
    restarted.undo(second.record_id, "analyst1")                       # still possible after the restart
    assert restarted.snapshot()["isolated_hosts"] == []
    assert restarted.execute(live("create_ticket", "t9")).record_id == "exec-0005"   # counter continues


def test_a_tampered_log_file_is_refused(tmp_path):
    path = tmp_path / "actions.jsonl"
    box = SandboxExecutor(ActionLog(path))
    box.execute(live("block_ip", "192.168.56.20"))
    box.execute(live("isolate_host", "h1"))
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["record"]["target"] = "10.0.0.1"
    path.write_text("\n".join([json.dumps(entry)] + lines[1:]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="corrupted"):
        ActionLog(path)


# ---- workflow with the sandbox -----------------------------------------------------------------------------
def test_approval_request_shows_what_would_happen():
    run = build_mock_workflow().start(LAB)
    preview = run.pending["preview"]
    assert preview["environment"] == "sandbox" and "victime-ubuntu" in preview["effect"] and preview["reversible"]


def test_nothing_changes_before_approval():
    wf = build_mock_workflow()
    wf.start(LAB)
    assert wf.executor.snapshot()["isolated_hosts"] == [] and wf.executor.log.entries == []


def test_approved_action_is_applied_in_the_sandbox_and_logged():
    wf = build_mock_workflow()
    wf.start(LAB)
    run = wf.resume(BASE_ID, decision())
    result = run.state["execution_result"]
    assert result["status"] == "applied" and result["executed"] is True and result["environment"] == "sandbox"
    assert wf.executor.snapshot()["isolated_hosts"] == ["victime-ubuntu"]
    entry = wf.executor.log.entries[0]["record"]
    assert entry["actor"] == "analyst1" and entry["alert_id"] == BASE_ID and entry["status"] == "applied"
    assert run.state["audit"][-1]["output"]["record_id"] == result["record_id"]


def test_rejected_action_leaves_the_sandbox_untouched():
    wf = build_mock_workflow()
    wf.start(LAB)
    wf.resume(BASE_ID, decision("rejected"))
    assert wf.executor.snapshot()["isolated_hosts"] == [] and wf.executor.log.entries == []


def test_undo_through_the_workflow():
    wf = build_mock_workflow()
    wf.start(LAB)
    wf.resume(BASE_ID, decision())
    record = wf.undo(BASE_ID, "analyst2", reason="false positive")
    assert record.status == "undone" and wf.executor.snapshot()["isolated_hosts"] == []
    state = wf.status(BASE_ID).state
    assert state["audit"][-1]["agent_name"] == "undo" and state["audit"][-1]["input"]["reason"] == "false positive"
    assert state["execution_result"]["undone"] is True
    assert [e["record"]["status"] for e in wf.executor.log.entries] == ["applied", "undone"]
    with pytest.raises(UndoError):
        wf.undo(BASE_ID, "analyst2")


def test_undo_needs_something_to_undo():
    wf = build_mock_workflow()
    wf.start(LAB)
    with pytest.raises(ValueError, match="nothing to undo"):
        wf.undo(BASE_ID, "analyst1")
    with pytest.raises(ValueError, match="no executor"):
        build_mock_workflow(executor=None).undo(BASE_ID, "analyst1")


def test_only_authorized_approvers_can_approve_or_undo():
    wf = build_mock_workflow(authorize=allowlist("analyst1", "lead"))
    wf.start(LAB)
    outsider = wf.resume(BASE_ID, decision(approver="intern"))
    assert outsider.state["approval"] == "rejected" and wf.executor.log.entries == []
    approval = next(a for a in outsider.state["audit"] if a["agent_name"] == "approval")
    assert approval["output"]["problem"] == "approver not authorized" and approval["output"]["approver"] == "intern"

    wf2 = build_mock_workflow(authorize=allowlist("analyst1"))
    wf2.start(LAB)
    wf2.resume(BASE_ID, decision(approver="analyst1"))
    with pytest.raises(PermissionError):
        wf2.undo(BASE_ID, "intern")
    assert wf2.executor.snapshot()["isolated_hosts"] == ["victime-ubuntu"]


def test_a_failing_authorizer_never_grants_access():
    def broken(approver, action):
        raise RuntimeError("directory down")

    wf = build_mock_workflow(authorize=broken)
    wf.start(LAB)
    assert wf.resume(BASE_ID, decision()).state["approval"] == "rejected"


def test_a_failing_executor_does_not_break_the_workflow():
    class Broken(SandboxExecutor):
        def execute(self, action, actor="system"):
            raise RuntimeError("disk full")

    wf = build_mock_workflow(executor=Broken())
    wf.start(LAB)
    run = wf.resume(BASE_ID, decision())
    assert run.status == "completed" and run.state["execution_result"]["status"] == "failed"
    assert "disk full" in run.state["execution_result"]["reason"]


def test_execute_refuses_a_well_formed_action_for_the_wrong_target_even_if_approved():
    box = SandboxExecutor()
    node = make_execute_node(box)
    tampered = action("block_ip", "8.8.8.8").model_dump()           # passes the schema, is not the alert's IP
    out = node({"alert": LAB, "risk": RISK, "approval": "approved", "proposed_action": tampered})
    assert out["execution_result"]["status"] == "refused" and "src_ip" in out["execution_result"]["reason"]
    assert box.snapshot()["blocked_ips"] == [] and box.log.entries == []


def test_execute_refuses_when_the_risk_is_too_low_for_the_action():
    box = SandboxExecutor()
    out = make_execute_node(box)({"alert": LAB, "risk": {"level": "low"}, "approval": "approved",
                                  "proposed_action": action().model_dump()})
    assert out["execution_result"]["status"] == "refused" and box.log.entries == []


def test_the_actor_in_the_log_is_the_approver_from_the_audit_trail():
    wf = build_mock_workflow()
    wf.start(LAB)
    wf.resume(BASE_ID, decision(approver="lead"))
    assert wf.executor.log.entries[0]["record"]["actor"] == "lead"


def test_two_alerts_use_the_same_sandbox_without_interference():
    wf = build_mock_workflow()
    wf.start(LAB)
    other = {**LAB, "alert_id": "other-1", "hostname": "web-01", "src_ip": "192.168.56.21"}
    wf.start(other)
    wf.resume(BASE_ID, decision())
    wf.resume("other-1", {**decision(), "alert_id": "other-1"})
    snap = wf.executor.snapshot()
    # the second alert has no compromise signals (it is not in the mock store): medium risk, so only a block
    assert snap["isolated_hosts"] == ["victime-ubuntu"] and snap["blocked_ips"] == ["192.168.56.21"]

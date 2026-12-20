import pytest
from langgraph.checkpoint.memory import MemorySaver
from pydantic import ValidationError

from cybersoc.agents.graph_clients import MockGraphClient
from cybersoc.agents.investigation import RulePlanner, investigate
from cybersoc.agents.kg_agent import run_kg
from cybersoc.agents.response import build_reason, candidate_actions, make_response_node, propose_action
from cybersoc.agents.risk import assess_risk, extract_signals, level_for, make_risk_node
from cybersoc.agents.schemas import Alert, ApprovalDecision, ResponseAction
from cybersoc.agents.tools import MockToolBox
from cybersoc.agents.workflow import (
    SOCWorkflow, WorkflowRun, build_mock_workflow, make_execute_node, run_workflow,
)

BASE_ID = "1794430113.2408712"
LAB = {"alert_id": BASE_ID, "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5, "rule_id": "5760",
       "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu", "src_ip": "192.168.56.20",
       "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}
QUIET = {"alert_id": "hb-1", "hostname": "h-quiet", "severity": 2, "rule_id": "9999",
         "rule_desc": "Routine heartbeat received."}
TRIAGE = {"category": "brute_force", "severity": "medium", "mitre": "T1110"}


def lab_evidence():
    a = Alert(**LAB)
    inv = investigate(a, TRIAGE, MockToolBox(), RulePlanner()).evidence
    kg = run_kg(a, MockGraphClient()).evidence
    return [e.model_dump() for e in inv + kg]


def decision(alert_id=BASE_ID, verdict="approved", **kw):
    return {"alert_id": alert_id, "decision": verdict, "approver": "analyst1", "comment": "ok", **kw}


# ---- evidence facts -------------------------------------------------------------------------------
def test_tools_and_kg_attach_structured_facts():
    kinds = {e["facts"].get("kind") for e in lab_evidence()}
    assert kinds == {"related_alerts", "ip_reputation", "log_search", "user_activity",
                     "technique", "groups", "same_source_alerts", "vulnerabilities"}
    related = next(e for e in lab_evidence() if e["facts"].get("kind") == "related_alerts")
    assert related["facts"]["rule_counts"]["5715"] == 1 and related["facts"]["count"] == 17


# ---- risk -----------------------------------------------------------------------------------------------
def test_lab_alert_is_critical_with_a_full_explanation():
    r = assess_risk(Alert(**LAB), TRIAGE, "medium", lab_evidence())
    assert r.level == "critical" and r.score == 95
    assert r.signals == ["successful_login_after_failures", "new_account_created", "privilege_use",
                         "known_threat_group", "high_cvss_vulnerability"]
    assert "triage severity medium (+30)" in r.justification and r.justification.endswith("= 95.")


def test_risk_is_deterministic():
    a, ev = Alert(**LAB), lab_evidence()
    assert assess_risk(a, TRIAGE, "medium", ev) == assess_risk(a, TRIAGE, "medium", ev)


def test_quiet_alert_is_low_risk():
    r = assess_risk(Alert(**QUIET), {"category": "benign", "severity": "low", "mitre": "none"}, "medium", [])
    assert r.level == "low" and r.signals == [] and r.score == 17


def test_score_is_capped_at_100():
    r = assess_risk(Alert(**LAB), {"severity": "critical"}, "critical", lab_evidence())
    assert r.score == 100 and "capped at 100" in r.justification


def test_unusable_triage_does_not_underrate_a_serious_alert():
    r = assess_risk(Alert(**{**LAB, "severity": 10}), None, None, [])
    assert "triage unavailable" in r.justification and r.score == 60 and r.level == "high"


def test_evidence_without_facts_does_not_crash():
    plain = [{"origin": "logs", "ref": "x", "text": "t"}]
    assert assess_risk(Alert(**LAB), TRIAGE, "medium", plain).signals == []


@pytest.mark.parametrize("score,level", [(0, "low"), (24, "low"), (25, "medium"), (49, "medium"),
                                         (50, "high"), (74, "high"), (75, "critical"), (100, "critical")])
def test_level_thresholds(score, level):
    assert level_for(score) == level


def test_malicious_ip_signal():
    ev = [{"facts": {"kind": "ip_reputation", "verdict": "malicious", "ip": "185.220.101.5"}}]
    assert extract_signals(Alert(**LAB), ev) == ["malicious_ip"]


def test_agent_tampering_signal_comes_from_the_alert_itself():
    assert extract_signals(Alert(alert_id="a", hostname="h", rule_id="506"), []) == ["agent_tampering"]


# ---- response ---------------------------------------------------------------------------------------------
def risk_for(level="critical", signals=("successful_login_after_failures",), score=90):
    return {"level": level, "score": score, "signals": list(signals)}


def test_compromised_host_is_isolated():
    action, rejected = propose_action(Alert(**LAB), risk_for())
    assert (action.action_type, action.target, action.risk_level) == ("isolate_host", "victime-ubuntu", "high")
    assert rejected == [] and action.requires_approval and action.dry_run
    assert action.reason.startswith("Risk critical (90/100)")


def test_brute_force_without_compromise_blocks_the_source():
    action, _ = propose_action(Alert(**LAB), risk_for("medium", (), 40))
    assert (action.action_type, action.target) == ("block_ip", "192.168.56.20")


def test_medium_risk_without_source_collects_logs():
    action, _ = propose_action(Alert(alert_id="a", hostname="web-01"), risk_for("medium", (), 40))
    assert (action.action_type, action.target) == ("collect_logs", "web-01")


def test_low_risk_only_opens_a_ticket():
    action, _ = propose_action(Alert(**LAB), risk_for("low", (), 10))
    assert (action.action_type, action.target) == ("create_ticket", BASE_ID)


@pytest.mark.parametrize("src,why", [("127.0.0.1", "non-routable"), ("192.168.56.10", "protected"),
                                     ("192.168.56.11", "protected")])
def test_unsafe_block_targets_are_rejected_and_logged(src, why):
    alert = Alert(**{**LAB, "src_ip": src})
    action, rejected = propose_action(alert, risk_for("medium", (), 40))
    assert action.action_type == "collect_logs"                # safe fallback
    assert rejected[0]["candidate"] == f"block_ip:{src}" and why in rejected[0]["reason"]


def test_bad_hostname_falls_back_to_a_ticket():
    alert = Alert(**{**LAB, "hostname": "web-01; rm -rf /", "src_ip": None})
    action, rejected = propose_action(alert, risk_for())
    assert action.action_type == "create_ticket" and len(rejected) == 2


def test_candidates_are_ordered_most_protective_first():
    names = [c["action_type"] for c in candidate_actions(Alert(**LAB), risk_for())]
    assert names == ["isolate_host", "block_ip", "collect_logs", "create_ticket"]


def test_reason_is_bounded():
    assert len(build_reason({"level": "high", "score": 70, "signals": ["x"] * 200})) <= 300


def test_risk_and_response_nodes():
    state = {"alert": LAB, "triage": TRIAGE, "asset_criticality": "medium", "evidence": lab_evidence()}
    out = make_risk_node()(state)
    assert out["risk"]["level"] == "critical" and out["audit"][0]["agent_name"] == "risk"
    out2 = make_response_node()({**state, **out})
    assert out2["proposed_action"]["action_type"] == "isolate_host" and out2["action_retries"] == 0


# ---- full workflow --------------------------------------------------------------------------------------------
def test_workflow_pauses_for_approval_and_executes_nothing():
    run = build_mock_workflow().start(LAB)
    assert run.status == "awaiting_approval" and run.thread_id == BASE_ID
    request = run.pending
    assert request["type"] == "approval_request" and request["alert_id"] == BASE_ID
    assert request["proposed_action"]["action_type"] == "isolate_host"
    assert request["risk"]["level"] == "critical"
    assert run.state.get("approval") is None and run.state.get("execution_result") is None


def test_without_an_executor_the_approved_action_is_only_recorded_as_dry_run():
    wf = build_mock_workflow(executor=None)
    wf.start(LAB)
    run = wf.resume(BASE_ID, decision())
    assert run.status == "completed" and run.state["approval"] == "approved"
    assert run.state["execution_result"]["status"] == "dry_run_recorded"
    assert run.state["execution_result"]["executed"] is False
    final = run.state["audit"][-1]
    assert final["agent_name"] == "audit" and final["output"]["path"] == "response"
    agents = [a["agent_name"] for a in run.state["audit"]]
    assert agents[0] == "triage" and agents[-3:] == ["approval", "execute", "audit"]
    assert {"investigation", "rag", "kg", "risk", "response"} <= set(agents)


def test_rejected_action_is_skipped():
    wf = build_mock_workflow()
    wf.start(LAB)
    run = wf.resume(BASE_ID, decision(verdict="rejected"))
    assert run.state["approval"] == "rejected" and run.state["execution_result"]["status"] == "skipped"


@pytest.mark.parametrize("bad", [
    {"alert_id": BASE_ID, "decision": "maybe", "approver": "x"},                 # unknown verdict
    {"alert_id": BASE_ID, "decision": "approved"},                                # no approver
    {"alert_id": "another-alert", "decision": "approved", "approver": "x"},      # wrong alert
    "approved",                                                                    # not even an object
])
def test_unclear_approvals_count_as_rejections(bad):
    wf = build_mock_workflow()
    wf.start(LAB)
    run = wf.resume(BASE_ID, bad)
    assert run.state["approval"] == "rejected" and run.state["execution_result"]["status"] == "skipped"
    approval = next(a for a in run.state["audit"] if a["agent_name"] == "approval")
    assert approval["output"]["problem"]


def test_approval_decision_object_is_accepted():
    wf = build_mock_workflow()
    wf.start(LAB)
    run = wf.resume(BASE_ID, ApprovalDecision(alert_id=BASE_ID, decision="approved", approver="analyst1"))
    assert run.state["approval"] == "approved"


def test_quiet_alert_is_closed_without_asking_anyone():
    run = build_mock_workflow().start(QUIET)
    assert run.status == "completed" and run.pending is None
    assert run.state.get("proposed_action") is None and run.state.get("approval") is None
    assert [a["agent_name"] for a in run.state["audit"]] == ["triage", "audit"]
    assert run.state["audit"][-1]["output"]["path"] == "closed_after_triage"


def test_quiet_alert_on_a_critical_asset_is_investigated():
    run = build_mock_workflow().start({**QUIET, "alert_id": "hb-2", "hostname": "srv-db01"})
    assert run.status == "awaiting_approval" and run.state["risk"]["level"] in ("low", "medium")


def test_workflow_cannot_be_started_twice_for_the_same_alert():
    wf = build_mock_workflow()
    wf.start(LAB)
    with pytest.raises(ValueError):
        wf.start(LAB)


def test_malformed_alert_is_refused_before_anything_runs():
    with pytest.raises(ValidationError):
        build_mock_workflow().start({"alert_id": "x"})


def test_resume_requires_a_paused_workflow():
    wf = build_mock_workflow()
    with pytest.raises(ValueError):
        wf.resume("unknown", decision("unknown"))
    wf.start(LAB)
    wf.resume(BASE_ID, decision())
    with pytest.raises(ValueError):
        wf.resume(BASE_ID, decision())               # already completed


def test_two_alerts_do_not_mix():
    wf = build_mock_workflow()
    wf.start(LAB)
    wf.start({**LAB, "alert_id": "other-1"})
    first = wf.resume(BASE_ID, decision())
    assert wf.status("other-1").status == "awaiting_approval" and first.state["alert"]["alert_id"] == BASE_ID


def test_start_and_resume_can_happen_in_separate_requests():
    saver = MemorySaver()                            # same checkpointer, two workflow objects
    build_mock_workflow(checkpointer=saver).start(LAB)
    other = build_mock_workflow(checkpointer=saver)
    assert other.status(BASE_ID).status == "awaiting_approval"
    assert other.resume(BASE_ID, decision()).state["approval"] == "approved"


def test_extra_evidence_source_plugs_in_in_parallel():
    def threat_intel(state):                         # stands for Karima's agent
        return {"evidence": [{"origin": "threat_intel", "ref": "ti-1", "title": "TI", "text": "mock",
                              "facts": {"kind": "ip_reputation", "verdict": "malicious", "ip": "x"}}],
                "audit": [{"agent_name": "threat_intel"}]}

    run = build_mock_workflow(extra_evidence_nodes={"threat_intel": threat_intel}).start(LAB)
    assert "malicious_ip" in run.state["risk"]["signals"]
    assert any(a["agent_name"] == "threat_intel" for a in run.state["audit"])


def test_run_workflow_helper_uses_mocks():
    run = run_workflow(LAB)
    assert isinstance(run, WorkflowRun) and run.status == "awaiting_approval"


# ---- execute node: second barrier ------------------------------------------------------------------------------
def test_execute_refuses_a_tampered_action_even_if_approved():
    node = make_execute_node()
    tampered = {"alert_id": "a", "action_type": "block_ip", "target": "1.2.3.4; rm -rf /", "reason": "x",
                "risk_level": "high", "requires_approval": True, "dry_run": True}
    out = node({"alert": LAB, "approval": "approved", "proposed_action": tampered})
    assert out["execution_result"]["status"] == "refused" and out["execution_result"]["executed"] is False


def test_execute_refuses_a_protected_target():
    node = make_execute_node()
    action = ResponseAction(action_type="block_ip", target="192.168.56.10", reason="x", risk_level="low").model_dump()
    out = node({"alert": LAB, "approval": "approved", "proposed_action": action})
    assert out["execution_result"]["status"] == "refused"


def test_execute_refuses_when_not_approved():
    action = ResponseAction(action_type="create_ticket", target="a1", reason="x", risk_level="low").model_dump()
    for approval in (None, "rejected", "pending"):
        out = make_execute_node()({"alert": LAB, "approval": approval, "proposed_action": action})
        assert out["execution_result"]["status"] == "skipped"

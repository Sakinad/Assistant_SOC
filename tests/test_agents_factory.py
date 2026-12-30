"""The factory picks real modules when configured and says so when it falls back."""
from cybersoc.agents.factory import build_soc_workflow
from cybersoc.agents.mocks import MockRetriever

ALERT = {"alert_id": "lab-5760", "hostname": "victime-ubuntu", "severity": 10, "rule_id": "5760",
         "rule_desc": "sshd: authentication failed.", "src_ip": "192.168.56.20", "user": "root"}


def test_without_configuration_everything_is_mock_and_warned():
    assembly = build_soc_workflow({}, retriever=MockRetriever())
    assert assembly.info["mode"] == "stub"
    assert assembly.info["graph"] == "mock"
    assert any("stub" in w for w in assembly.warnings)
    assert any("graph is the mock" in w for w in assembly.warnings)


def test_missing_corpus_falls_back_loudly(tmp_path):
    assembly = build_soc_workflow({}, chunks_path=tmp_path / "nope.jsonl")
    assert assembly.info["retrieval"] == "mock"
    assert any("not found" in w for w in assembly.warnings)


def test_threat_intel_agent_runs_in_the_graph():
    run = build_soc_workflow({}, retriever=MockRetriever()).workflow.start(ALERT)
    agents = {entry["agent_name"] for entry in run.state["audit"]}
    assert "threat_intel" in agents
    off = build_soc_workflow({}, retriever=MockRetriever(), with_threat_intel=False).workflow.start(ALERT)
    assert "threat_intel" not in {entry["agent_name"] for entry in off.state["audit"]}


def test_approvers_env_restricts_who_can_approve():
    assembly = build_soc_workflow({"CYBERSOC_APPROVERS": "chayma, sakina"}, retriever=MockRetriever())
    assert assembly.info["approvers"] == "restricted"
    wf = assembly.workflow
    wf.start(ALERT)
    done = wf.resume("lab-5760", {"alert_id": "lab-5760", "decision": "approved", "approver": "intern"})
    assert done.state["approval"] == "rejected"
    assert done.state["execution_result"]["status"] != "applied"


def test_an_approved_action_still_goes_through_the_sandbox():
    wf = build_soc_workflow({}, retriever=MockRetriever()).workflow
    wf.start(ALERT)
    done = wf.resume("lab-5760", {"alert_id": "lab-5760", "decision": "approved", "approver": "chayma"})
    assert done.state["approval"] == "approved"
    assert done.state["execution_result"]["status"] == "applied"

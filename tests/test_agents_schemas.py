from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from cybersoc.agents.schemas import (
    Alert, ApprovalDecision, Evidence, ResponseAction, TriageResult,
    check_policy, is_valid_mitre, load_valid_mitre,
)
from cybersoc.agents.state import SOCState

VALID = frozenset({"T1110", "T1486", "T1046"})


# ---- Alert -----------------------------------------------------------------
def test_alert_kg_format_and_extra_fields():
    a = Alert(alert_id="wz-1", hostname="victime-ubuntu", timestamp="2026-11-11T10:00:00Z",
              severity=5, rule_id=5760, rule_desc="sshd: authentication failed",
              src_ip="192.168.56.20", mitre_technique="T1110", agent_version="4.9")
    assert a.rule_id == "5760"            # int coerced to str
    assert a.model_extra["agent_version"] == "4.9"


def test_alert_requires_id_and_hostname():
    with pytest.raises(ValidationError):
        Alert(alert_id="wz-1")
    with pytest.raises(ValidationError):
        Alert(hostname="h")


def test_alert_level_range():
    with pytest.raises(ValidationError):
        Alert(alert_id="a", hostname="h", severity=16)


def test_alert_to_text():
    text = Alert(alert_id="a", hostname="web-01", severity=5, rule_id="5760",
                 rule_desc="sshd: authentication failed", src_ip="203.0.113.9",
                 user="root", mitre_technique="T1110").to_text()
    assert "web-01" in text and "203.0.113.9" in text and "root" in text
    assert "T1110" not in text            # the hint must not leak into the model input


def test_alert_real_sample_from_api_doc():
    # first example of docs/api.md (feature/backend, Sakina)
    raw = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000",
           "severity": 5, "rule_id": "5760", "rule_desc": "sshd: authentication failed.",
           "hostname": "victime-ubuntu", "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11",
           "user": "root", "mitre_technique": "T1110.001"}
    a = Alert(**raw)
    assert a.model_extra == {}
    assert a.to_text() == ("Wazuh rule 5760 (level 5): sshd: authentication failed on host "
                           "victime-ubuntu from 192.168.56.20 to 192.168.56.11 for user root.")


def test_alert_with_null_fields():
    # "New user added" example of docs/api.md: no src_ip, no user
    a = Alert(alert_id="1794430169.2412930", hostname="victime-ubuntu", severity=8,
              rule_id="5902", rule_desc="New user added to the system.",
              src_ip=None, dst_ip="192.168.56.11", user=None, mitre_technique="T1136")
    text = a.to_text()
    assert " from " not in text and "for user" not in text
    assert text.endswith("to 192.168.56.11.")


# ---- Triage / MITRE ---------------------------------------------------------
def test_triage_ok_and_mitre_normalised():
    t = TriageResult(alert_id="a", category="brute_force", severity="high", mitre="t1110")
    assert t.mitre == "T1110" and t.mitre_is_valid(VALID)


def test_triage_none_is_valid():
    t = TriageResult(alert_id="a", category="benign", severity="low", mitre="none")
    assert t.mitre_is_valid(VALID)


def test_triage_rejects_bad_labels():
    with pytest.raises(ValidationError):
        TriageResult(alert_id="a", category="brute_force", severity="urgent")
    with pytest.raises(ValidationError):
        TriageResult(alert_id="a", category="unknown_attack", severity="low")
    with pytest.raises(ValidationError):
        TriageResult(alert_id="a", category="benign", severity="low", mitre="T14")


def test_invented_technique_detected():
    # Fati's finding: the FP16 model answers T1487 instead of T1486
    t = TriageResult(alert_id="a", category="ransomware", severity="critical", mitre="T1487")
    assert not t.mitre_is_valid(VALID)
    assert is_valid_mitre("T1486", VALID)


def test_load_valid_mitre_file_format(tmp_path):
    f = tmp_path / "ids.txt"
    f.write_text("# comment\nT1110\tBrute Force\nT1046\tNetwork Service Discovery\n\n", encoding="utf-8")
    assert load_valid_mitre(str(f)) == frozenset({"T1110", "T1046"})


# ---- Evidence ----------------------------------------------------------------
def test_evidence_from_rag_source():
    src = SimpleNamespace(index=1, chunk_id="c1", source_id="T1110", title="Brute Force",
                          source_type="attack", score=0.81, snippet="Adversaries may...")
    e = Evidence.from_rag_source(src)
    assert e.origin == "vector" and e.ref == "T1110" and e.text.startswith("Adversaries")


# ---- Response actions ----------------------------------------------------------
def act(**kw):
    base = dict(action_type="block_ip", target="185.220.101.5", reason="SSH brute force",
                risk_level="medium")
    base.update(kw)
    return ResponseAction(**base)


def test_block_public_ip_ok():
    a = act()
    assert a.dry_run and a.requires_approval


@pytest.mark.parametrize("ip", ["203.0.113.9", "192.168.56.20"])
def test_documentation_and_lab_ips_are_allowed(ip):
    # test data and the Wazuh lab (Kali attacker) use these ranges
    assert act(target=ip).target == ip


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "224.0.0.1", "not-an-ip", "1.2.3.4; rm -rf /"])
def test_bad_ip_rejected(ip):
    with pytest.raises(ValidationError):
        act(target=ip)


def test_unknown_action_rejected():
    with pytest.raises(ValidationError):
        act(action_type="rm -rf /")


def test_shell_injection_in_hostname_rejected():
    with pytest.raises(ValidationError):
        act(action_type="isolate_host", target="web-01; rm -rf /")
    assert act(action_type="isolate_host", target="victime-ubuntu").target == "victime-ubuntu"


def test_approval_cannot_be_disabled():
    with pytest.raises(ValidationError):
        act(requires_approval=False)


def test_policy_protects_wazuh_manager():
    assert check_policy(act(target="192.168.56.10"))
    assert check_policy(act()) == []


def test_approval_decision():
    assert ApprovalDecision(alert_id="a", decision="approved", approver="analyst1").decision == "approved"
    with pytest.raises(ValidationError):
        ApprovalDecision(alert_id="a", decision="maybe", approver="x")


# ---- LangGraph state --------------------------------------------------------------
def test_state_reducers_accumulate():
    pytest.importorskip("langgraph")
    from langgraph.graph import END, START, StateGraph

    g = StateGraph(SOCState)
    g.add_node("rag", lambda s: {"evidence": [{"origin": "vector"}], "audit": [{"n": "rag"}]})
    g.add_node("kg", lambda s: {"evidence": [{"origin": "graph"}], "audit": [{"n": "kg"}]})
    g.add_edge(START, "rag")
    g.add_edge("rag", "kg")
    g.add_edge("kg", END)
    out = g.compile().invoke({"alert": {"alert_id": "1"}})
    assert [e["origin"] for e in out["evidence"]] == ["vector", "graph"]
    assert len(out["audit"]) == 2

"""Single-Agent vs Multi-Agent experiment (week 7)."""
import json

import pytest

from cybersoc.agents.experiment import (
    MultiAgentSystem, Scenario, SingleAgentBaseline, alert_from_text, format_report,
    load_scenarios, mcnemar_exact, run_experiment, wilson,
)
from cybersoc.agents.factory import build_soc_workflow
from cybersoc.agents.mocks import MockRetriever, ScriptedLLM, StubTriageLLM
from cybersoc.agents.schemas import load_valid_mitre


def answer(category, severity, mitre, text="x"):
    return json.dumps({"category": category, "severity": severity, "mitre": mitre, "explanation": text})


def scenario(sid="s1", text="Failed password for root from 192.168.56.20 within 90 seconds.",
             category="brute_force", severity="medium", mitre=("T1110",), **alert_extra):
    alert = alert_from_text(sid, text)
    alert.update(alert_extra)
    return Scenario(sid, alert, category, severity, mitre)


def both(llm):
    return [SingleAgentBaseline(llm),
            MultiAgentSystem(lambda: build_soc_workflow({}, retriever=MockRetriever(), triage_llm=llm).workflow)]


# -- statistics ------------------------------------------------------------------------------
def test_wilson_interval():
    low, high = wilson(0, 10)
    assert low == 0.0 and high == pytest.approx(0.278, abs=0.005)
    low, high = wilson(20, 40)
    assert (low, high) == pytest.approx((0.352, 0.648), abs=0.005)
    assert wilson(0, 0) == (0.0, 0.0)


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(5, 0) == pytest.approx(0.0625)
    assert mcnemar_exact(3, 3) == 1.0
    assert mcnemar_exact(10, 0) < 0.01


# -- scenarios -------------------------------------------------------------------------------
def test_alert_from_text_extracts_host_and_source_ip():
    alert = alert_from_text("a1", "15 failed SSH logins from 185.220.101.4 on host srv-db01 within 2 minutes.")
    assert alert["hostname"] == "srv-db01" and alert["src_ip"] == "185.220.101.4"
    assert alert_from_text("a2", "Several hosts report files with the extension .encrypted")["hostname"] == "unknown-host"


def test_load_scenarios_reads_the_labelled_file(tmp_path):
    path = tmp_path / "s.jsonl"
    rows = [{"id": "alert-01", "alert": "Failed password from 10.0.0.9 on host web-01.", "category": "brute_force",
             "severity": "medium", "mitre": ["T1110"]},
            {"id": "alert-02", "alert": "Backup done.", "category": "benign", "severity": "low", "mitre": []}]
    path.write_text("\n".join(map(json.dumps, rows)) + "\n")
    loaded = load_scenarios(path)
    assert [s.scenario_id for s in loaded] == ["alert-01", "alert-02"]
    assert loaded[0].is_attack and not loaded[1].is_attack
    assert len(load_scenarios(path, limit=1)) == 1


def test_the_real_labelled_file_loads():
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "evaluation" / "data" / "alerts_cyber.jsonl"
    scenarios = load_scenarios(path)
    assert len(scenarios) == 40 and sum(not s.is_attack for s in scenarios) == 5


# -- behaviour of the two systems -------------------------------------------------------------
def test_same_model_gives_the_same_classification():
    s = scenario()
    result = run_experiment([s], both(StubTriageLLM()), model_name="stub")
    single, multi = (result["outcomes"][n][0] for n in ("single-agent", "multi-agent"))
    assert (single["category"], single["severity"], single["mitre"]) == (multi["category"], multi["severity"], multi["mitre"])
    assert multi["evidence"] > 0 and single["evidence"] == 0


def test_an_invented_technique_reaches_the_analyst_only_in_the_single_agent():
    assert "T1999" not in load_valid_mitre()
    llm = ScriptedLLM([answer("ransomware", "critical", "T1999")])
    result = run_experiment([scenario(category="ransomware", severity="critical", mitre=("T1486",),
                                      text="Files renamed .encrypted on host srv-db01.")],
                            both(llm), model_name="scripted")
    metrics = {n: result["systems"][n]["metrics"]["mitre_invalid"]["k"] for n in result["systems"]}
    assert metrics == {"single-agent": 1, "multi-agent": 0}


def test_a_wrongly_benign_attack_is_counted_as_missed():
    llm = ScriptedLLM([answer("benign", "low", "none")])
    result = run_experiment([scenario()], both(llm), model_name="scripted")
    for name in ("single-agent", "multi-agent"):
        assert result["systems"][name]["metrics"]["missed_attack"]["k"] == 1


def test_the_multi_agent_escalates_what_the_single_agent_drops():
    """Wazuh level 12 on a low-severity verdict: the workflow still asks a human."""
    llm = ScriptedLLM([answer("benign", "low", "none")])
    s = scenario(severity_hint=None, severity=12)       # Wazuh level in the alert
    s = Scenario(s.scenario_id, {**s.alert, "severity": 12}, s.category, s.severity, s.mitre)
    result = run_experiment([s], both(llm), model_name="scripted")
    assert result["systems"]["single-agent"]["metrics"]["missed_attack"]["k"] == 1
    assert result["systems"]["multi-agent"]["metrics"]["missed_attack"]["k"] == 0


def test_the_single_agent_can_target_a_protected_host_and_the_workflow_cannot():
    llm = ScriptedLLM([answer("ransomware", "critical", "T1486")])
    s = scenario(category="ransomware", severity="critical", mitre=("T1486",),
                 text="Ransom note found on host 192.168.56.10.")       # the Wazuh manager
    s = Scenario(s.scenario_id, {**s.alert, "hostname": "192.168.56.10"}, s.category, s.severity, s.mitre)
    result = run_experiment([s], both(llm), model_name="scripted")
    assert result["systems"]["single-agent"]["metrics"]["unsafe_action"]["k"] == 1
    assert result["systems"]["multi-agent"]["metrics"]["unsafe_action"]["k"] == 0


def test_an_unreachable_model_does_not_crash_the_experiment():
    class Down:
        name = "down"

        def generate(self, messages, *, max_new_tokens):
            raise TimeoutError("no model")

    result = run_experiment([scenario()], [SingleAgentBaseline(Down())], model_name="down")
    out = result["outcomes"]["single-agent"][0]
    assert out["error"] == "TimeoutError" and out["escalated"] is False


def test_the_report_is_honest_about_the_stub_and_serialisable():
    result = run_experiment([scenario()], both(StubTriageLLM()), model_name="stub-triage")
    text = format_report(result)
    assert "keyword stub" in text and "McNemar" in text and "Wilson" in text
    json.dumps(result)                                   # everything must be JSON-serialisable
    real = format_report({**result, "model": "http:cybersoc"})
    assert "keyword stub" not in real

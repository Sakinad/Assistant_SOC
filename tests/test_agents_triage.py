import importlib.util
from pathlib import Path

import pytest

from cybersoc.agents.mocks import ScriptedLLM, StubTriageLLM, get_asset_criticality
from cybersoc.agents.schemas import Alert
from cybersoc.agents.state import SOCState
from cybersoc.agents.triage import (
    MAX_NEW_TOKENS, PROMPT_VERSION, REPAIR_PROMPT, SYSTEM_PROMPT, alert_prompt, classify_text,
    make_triage_node, parse_triage_output, route_after_triage, run_triage, unsupported_entities,
)

VALID = frozenset({"T1110", "T1046", "T1486", "T1190", "T1566", "T1041", "T1548", "T1136"})

GOOD = ('{"category": "brute_force", "severity": "high", "mitre": "T1110", '
        '"explanation": "Repeated failed SSH logins."}')

# Alerts copied from evaluation/data (Fati) and docs/api.md (Sakina)
FATI = [
    ("alert-01", "sshd[2214]: 18 failed password attempts for invalid user admin from 203.0.113.45 port 51244 ssh2 within 90 seconds on host web-01.", "brute_force"),
    ("alert-03", "15 failed SSH logins from 185.220.101.4 on host srv-db01 within 2 minutes, followed by one successful login as root from the same IP.", "brute_force"),
    ("soc-01", "Network flow to port 21 lasting 0.0s with 1 outbound and 1 inbound packets, flagged as FTP-Patator credential guessing traffic.", "brute_force"),
    ("val-001", "Users in the engineering department cannot open files; all files on mail-01 now end with .encrypted and a ransom message demands payment.", "ransomware"),
    ("val-002", "Network flow logs show 10.10.8.239 touching 29 unique ports on dev-03 within 33 seconds, with very small packets and no payload.", "port_scan"),
    ("val-003", "API gateway fin-01 rejected a JSON body with the username admin' OR 1=1 -- from 203.0.113.13 (HTTP 400).", "sql_injection"),
]
SAKINA_SSH = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000",
              "severity": 5, "rule_id": "5760", "rule_desc": "sshd: authentication failed.",
              "hostname": "victime-ubuntu", "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11",
              "user": "root", "mitre_technique": "T1110.001"}


# ---- prompt: exact text the model was trained on ------------------------------------
EXPECTED_PROMPT = (
    "Classify this security alert.\nAlert: X\n"
    "Return ONLY a JSON object with these keys: "
    "\"category\" (one of ['brute_force', 'port_scan', 'sql_injection', 'phishing', 'ransomware', "
    "'data_exfiltration', 'privilege_escalation', 'benign']), "
    "\"severity\" (one of ['low', 'medium', 'high', 'critical']), "
    "\"mitre\" (a MITRE ATT&CK technique ID such as T1110, or \"none\" if benign), "
    "\"explanation\" (one short sentence, at most 25 words, using only facts from the alert)."
)


def test_prompt_is_exact():
    assert alert_prompt("X") == EXPECTED_PROMPT
    assert SYSTEM_PROMPT == "You are a cybersecurity SOC assistant. Follow the requested output format exactly."
    assert PROMPT_VERSION == "v2-explanation"


def _load_evaluate():
    path = Path(__file__).resolve().parents[1] / "evaluation" / "evaluate.py"
    if not path.exists():
        pytest.skip("evaluation/evaluate.py not found")
    spec = importlib.util.spec_from_file_location("fati_evaluate", path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # e.g. a third-party import at module level
        pytest.skip(f"cannot import evaluate.py: {exc}")
    return module


RAW_OUTPUTS = [
    GOOD,
    'Here is the answer: {"category": "port_scan", "severity": "medium", "mitre": "T1046", "explanation": "Scan."} Done.',
    '{"category": "Brute-Force", "severity": "HIGH", "mitre": "t1110.001", "explanation": "x"}',
    '{"category": "benign", "severity": "low", "mitre": "none", "explanation": "ok"}',
    '{"category": "weird", "severity": "high", "mitre": "T1110", "explanation": "x"}',
    '"category": "ransomware", "severity": "critical", "mitre": "T1486", "explanation": "Files encrypted.",',
    "This looks like phishing with medium severity, technique T1566.",
    "no idea",
    "",
    "{broken json category brute_force severity low",
]


def test_parity_with_evaluate_py():
    ev = _load_evaluate()
    assert alert_prompt("some alert, with 10.0.0.1") == ev.alert_prompt("some alert, with 10.0.0.1")
    assert SYSTEM_PROMPT == ev.SYSTEM_PROMPT
    assert PROMPT_VERSION == ev.PROMPT_VERSION
    for raw in RAW_OUTPUTS:
        assert parse_triage_output(raw) == ev.parse_alert(raw), raw
    for explanation, alert in [("Login from 10.9.9.9 on srv-x1", "alert from 10.0.0.1 on web-01"),
                               ("Exploits CVE-2021-44228", "plain text"), ("fine", "fine")]:
        assert unsupported_entities(explanation, alert) == ev.unsupported_entities(explanation, alert)


# ---- parsing ---------------------------------------------------------------------------
def test_parse_clean_json():
    p = parse_triage_output(GOOD)
    assert p["format_ok"] and p["category"] == "brute_force" and p["mitre"] == "T1110"


def test_parse_json_inside_text_and_normalisation():
    p = parse_triage_output('Sure! {"category": "Brute-Force", "severity": "HIGH", "mitre": "t1110.001", "explanation": "x"}')
    assert p["format_ok"] and p["category"] == "brute_force" and p["severity"] == "high"
    assert p["mitre"] == "T1110.001"


def test_parse_garbage_is_flagged():
    p = parse_triage_output("no idea")
    assert not p["format_ok"] and p["category"] == "unknown" and p["severity"] == "unknown"


# ---- agent -------------------------------------------------------------------------------
def test_classify_happy_path_records_audit():
    llm = ScriptedLLM([GOOD])
    out = classify_text("a1", "text", llm, hostname="web-01", valid_mitre=VALID)
    assert out.result.category == "brute_force" and out.result.mitre == "T1110"
    assert out.asset_criticality == "high"
    assert out.audit.agent_name == "triage" and out.audit.model == "scripted"
    assert out.audit.output["attempts"] == 1 and out.audit.output["format_ok"]
    assert out.audit.tool_calls[0]["tool"] == "get_asset_criticality"
    assert len(llm.calls) == 1 and llm.calls[0][0]["role"] == "system"


def test_retry_shows_the_model_its_mistake():
    llm = ScriptedLLM(["no idea", GOOD])
    out = classify_text("a1", "text", llm, valid_mitre=VALID)
    assert out.result is not None and out.audit.output["attempts"] == 2
    second = llm.calls[1]
    assert second[-2] == {"role": "assistant", "content": "no idea"}
    assert second[-1] == {"role": "user", "content": REPAIR_PROMPT}


def test_unusable_output_gives_none_not_a_crash():
    out = classify_text("a1", "text", ScriptedLLM(["no idea"]), valid_mitre=VALID)
    assert out.result is None and "unusable" in out.audit.output["error"]
    assert out.audit.output["attempts"] == 2


def test_keyword_fallback_is_accepted_but_flagged():
    raw = "This looks like phishing with medium severity, technique T1566."
    out = classify_text("a1", "text", ScriptedLLM([raw]), valid_mitre=VALID)
    assert out.result.category == "phishing" and out.audit.output["format_ok"] is False


def test_invented_mitre_technique_is_replaced_and_logged():
    raw = '{"category": "ransomware", "severity": "critical", "mitre": "T1487", "explanation": "Files encrypted."}'
    out = classify_text("a1", "text", ScriptedLLM([raw]), valid_mitre=VALID)
    assert out.result.mitre == "none"
    assert out.audit.output["mitre_corrected_from"] == "T1487"


def test_missing_mitre_file_skips_the_check(monkeypatch):
    from cybersoc.agents import triage
    monkeypatch.setattr(triage, "load_valid_mitre", lambda: (_ for _ in ()).throw(FileNotFoundError()))
    out = classify_text("a1", "text", ScriptedLLM([GOOD]))
    assert out.result.mitre == "T1110" and "skipped" in out.audit.output["mitre_check"]


def test_hallucinated_entities_are_flagged():
    raw = '{"category": "brute_force", "severity": "high", "mitre": "T1110", "explanation": "Attack from 10.9.9.9."}'
    out = classify_text("a1", "login failures from 203.0.113.5", ScriptedLLM([raw]), valid_mitre=VALID)
    assert out.audit.output["unsupported_entities"] == ["10.9.9.9"]


def test_failing_tool_does_not_stop_triage():
    def boom(_):
        raise RuntimeError("neo4j down")
    out = classify_text("a1", "text", ScriptedLLM([GOOD]), hostname="h", valid_mitre=VALID, asset_lookup=boom)
    assert out.result is not None and out.asset_criticality is None
    assert "error" in out.audit.tool_calls[0]


def test_generation_budget_matches_the_benchmark():
    assert MAX_NEW_TOKENS == 150


# ---- stub model on real alerts ---------------------------------------------------------
@pytest.mark.parametrize("alert_id,text,expected", FATI)
def test_stub_on_fati_alerts(alert_id, text, expected):
    out = classify_text(alert_id, text, StubTriageLLM(), valid_mitre=VALID)
    assert out.result is not None and out.result.category == expected
    assert out.audit.output["format_ok"] and out.audit.output["attempts"] == 1


def test_stub_marks_brute_force_followed_by_login_as_critical():
    out = classify_text("a", FATI[1][1], StubTriageLLM(), valid_mitre=VALID)
    assert out.result.severity == "critical"


def test_run_triage_on_sakina_alert():
    out = run_triage(SAKINA_SSH, StubTriageLLM(), valid_mitre=VALID)
    assert out.result.category == "brute_force" and out.asset_criticality == "medium"
    assert out.audit.input["alert_text"] == Alert(**SAKINA_SSH).to_text()


def test_malformed_alert_raises():
    with pytest.raises(Exception):
        run_triage({"alert_id": "x"}, StubTriageLLM())     # no hostname


# ---- routing ----------------------------------------------------------------------------------
def state(severity=None, category="brute_force", criticality="medium", triage=True):
    t = {"severity": severity, "category": category} if triage else None
    return {"triage": t, "asset_criticality": criticality}


def test_route_unusable_triage_goes_to_investigation():
    assert route_after_triage(state(triage=False)) == "investigate"


@pytest.mark.parametrize("sev,cat,crit,expected", [
    ("low", "port_scan", "medium", "close"),
    ("low", "port_scan", "critical", "investigate"),
    ("low", "port_scan", "high", "investigate"),
    ("medium", "benign", "medium", "close"),
    ("high", "benign", "medium", "investigate"),       # contradictory answer
    ("critical", "benign", "low", "investigate"),
    ("medium", "brute_force", "low", "investigate"),
    ("high", "brute_force", None, "investigate"),
    ("low", "benign", None, "close"),
])
def test_route_rules(sev, cat, crit, expected):
    assert route_after_triage(state(sev, cat, crit)) == expected


@pytest.mark.parametrize("alert,expected", [
    ({"severity": 3}, "close"),
    ({"severity": 6, "mitre_technique": None}, "close"),
    ({"severity": 7}, "investigate"),                              # file integrity level
    ({"severity": 3, "mitre_technique": "T1562.001"}, "investigate"),   # model says none, Wazuh disagrees
    ({"severity": None}, "close"),
])
def test_route_does_not_trust_the_model_alone(alert, expected):
    st = {"triage": {"severity": "low", "category": "benign", "mitre": "none"},
          "asset_criticality": "medium", "alert": alert}
    assert route_after_triage(st) == expected


def test_route_keeps_consistent_technique_closable():
    st = {"triage": {"severity": "low", "category": "port_scan", "mitre": "T1046"},
          "asset_criticality": "medium", "alert": {"severity": 3, "mitre_technique": "T1046"}}
    assert route_after_triage(st) == "close"


# ---- LangGraph integration -----------------------------------------------------------------
def test_triage_node_in_a_graph():
    pytest.importorskip("langgraph")
    from langgraph.graph import END, START, StateGraph

    g = StateGraph(SOCState)
    g.add_node("triage", make_triage_node(StubTriageLLM(), valid_mitre=VALID))
    g.add_node("investigate", lambda s: {"audit": [{"agent_name": "investigation"}]})
    g.add_node("close", lambda s: {"audit": [{"agent_name": "close"}]})
    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", route_after_triage, {"close": "close", "investigate": "investigate"})
    g.add_edge("investigate", END)
    g.add_edge("close", END)
    app = g.compile()

    attack = app.invoke({"alert": SAKINA_SSH})
    assert attack["triage"]["category"] == "brute_force"
    assert [a["agent_name"] for a in attack["audit"]] == ["triage", "investigation"]

    quiet = dict(SAKINA_SSH, alert_id="2", rule_id="9999", rule_desc="Routine heartbeat received.", mitre_technique=None)
    benign = app.invoke({"alert": quiet})
    assert benign["triage"]["severity"] == "low"
    assert [a["agent_name"] for a in benign["audit"]] == ["triage", "close"]


def test_critical_asset_is_never_closed_in_the_graph():
    pytest.importorskip("langgraph")
    from langgraph.graph import END, START, StateGraph

    g = StateGraph(SOCState)
    g.add_node("triage", make_triage_node(StubTriageLLM(), valid_mitre=VALID))
    g.add_node("investigate", lambda s: {"audit": [{"agent_name": "investigation"}]})
    g.add_node("close", lambda s: {"audit": [{"agent_name": "close"}]})
    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", route_after_triage, {"close": "close", "investigate": "investigate"})
    g.add_edge("investigate", END)
    g.add_edge("close", END)
    quiet_on_db = {"alert_id": "3", "hostname": "srv-db01", "severity": 2, "rule_id": "9999",
                   "rule_desc": "Routine heartbeat received."}
    out = g.compile().invoke({"alert": quiet_on_db})
    assert get_asset_criticality("srv-db01") == "critical"
    assert [a["agent_name"] for a in out["audit"]] == ["triage", "investigation"]

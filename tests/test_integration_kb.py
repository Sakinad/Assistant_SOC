"""Tests for the agent <-> knowledge-base integration (week 8)."""

from __future__ import annotations

import json

import pytest

from cybersoc.agents.investigation import Context, Step
from cybersoc.agents.schemas import Alert
from cybersoc.agents.tools import MockToolBox
from cybersoc.integration.agents_kb import (
    KB_TOOL,
    KnowledgePlanner,
    KnowledgeToolBox,
    build_query,
    run_alert,
)
from cybersoc.integration.knowledge import (
    EmptyKnowledgeBase,
    LexicalKnowledgeBase,
)

CHUNKS = [
    {
        "chunk_id": "attack-T1110::0000",
        "text": "Brute Force (T1110) — adversaries guess passwords by repeatedly "
        "attempting authentication until an account is compromised.",
        "metadata": {
            "title": "Brute Force",
            "source_type": "mitre_attack",
            "source_id": "T1110",
            "name": "Brute Force",
            "doc_id": "attack-T1110",
        },
    },
    {
        "chunk_id": "attack-T1059.001::0000",
        "text": "PowerShell (T1059.001) — adversaries abuse the PowerShell "
        "interpreter to execute commands and scripts.",
        "metadata": {
            "title": "PowerShell",
            "source_type": "mitre_attack",
            "source_id": "T1059.001",
            "name": "PowerShell",
            "doc_id": "attack-T1059.001",
        },
    },
    {
        "chunk_id": "cwe-CWE-79::0000",
        "text": "Cross-site Scripting (CWE-79) — neutralization of user input "
        "in web pages.",
        "metadata": {
            "title": "XSS",
            "source_type": "cwe",
            "source_id": "CWE-79",
            "name": "XSS",
            "doc_id": "cwe-CWE-79",
        },
    },
]

ALERT = {
    "alert_id": "lab-5760",
    "hostname": "victime-ubuntu",
    "severity": 10,
    "rule_id": "5760",
    "rule_desc": "sshd: authentication failed.",
    "src_ip": "192.168.56.20",
    "user": "root",
}


@pytest.fixture()
def corpus(tmp_path):
    path = tmp_path / "chunks.jsonl"
    path.write_text(
        "\n".join(json.dumps(item) for item in CHUNKS) + "\n", encoding="utf-8"
    )
    return path


@pytest.fixture()
def kb(corpus):
    return LexicalKnowledgeBase(corpus)


def test_lexical_search_returns_the_relevant_passage_first(kb) -> None:
    hits = kb.search("brute force authentication", top_k=2)

    assert hits, "no passage found"
    assert hits[0].source_id == "T1110"
    assert hits[0].source_type == "mitre_attack"
    assert hits[0].score > 0
    assert hits[0].chunk_id == "attack-T1110::0000"


def test_lexical_search_on_unknown_terms_returns_nothing(kb) -> None:
    assert kb.search("kubernetes ingress controller", top_k=3) == []


def test_lexical_search_ignores_an_empty_query(kb) -> None:
    assert kb.search("   ", top_k=3) == []


def test_build_query_drops_the_hostname_and_the_ip() -> None:
    alert = Alert.model_validate(ALERT)
    query = build_query(Context(alert=alert, triage={"category": "brute_force", "mitre": "T1110"}))

    assert "authentication failed" in query
    assert "brute force" in query
    assert "T1110" in query
    assert "192.168.56.20" not in query
    assert "victime-ubuntu" not in query


def test_toolbox_adds_one_tool_without_hiding_the_others(kb) -> None:
    inner = MockToolBox()
    box = KnowledgeToolBox(inner, kb)

    assert KB_TOOL in box.names()
    assert set(inner.names()).issubset(set(box.names()))
    described = {item["name"] for item in box.describe()}
    assert KB_TOOL in described
    assert "search_logs" in described


def test_knowledge_tool_records_the_sources_and_returns_evidence(kb) -> None:
    box = KnowledgeToolBox(MockToolBox(), kb, top_k=2)

    result = box.call(KB_TOOL, {"query": "brute force authentication"})

    assert result.ok
    assert result.origin == "vector"
    assert result.data["sources"]
    assert len(box.sources) == len(result.data["sources"])
    assert "T1110" in result.summary


def test_knowledge_tool_forwards_other_calls(kb) -> None:
    box = KnowledgeToolBox(MockToolBox(), kb)

    result = box.call("search_logs", {"query": "192.168.56.20", "hostname": "victime-ubuntu"})

    assert result.ok
    assert box.sources == []


def test_knowledge_tool_refuses_an_empty_query(kb) -> None:
    result = KnowledgeToolBox(MockToolBox(), kb).call(KB_TOOL, {})

    assert not result.ok
    assert result.error == "empty query"


def test_knowledge_tool_survives_a_broken_knowledge_base() -> None:
    class Broken:
        def search(self, query, top_k=5):
            raise RuntimeError("index unavailable")

    result = KnowledgeToolBox(MockToolBox(), Broken()).call(KB_TOOL, {"query": "brute force"})

    assert not result.ok
    assert "index unavailable" in result.error


def test_planner_asks_the_knowledge_base_once_then_defers(kb) -> None:
    planner = KnowledgePlanner()
    context = Context(alert=Alert.model_validate(ALERT), triage={"category": "brute_force"})

    first = planner.next_step(context)
    assert first == Step(KB_TOOL, {"query": build_query(context)})

    context.calls.append((KB_TOOL, {"query": "x"}))
    second = planner.next_step(context)
    assert second.tool == "get_related_alerts"


def test_run_alert_produces_a_cited_result(kb) -> None:
    from cybersoc.agents.mocks import StubTriageLLM
    from cybersoc.llmops.tracing import Tracer

    tracer = Tracer()
    result = run_alert(ALERT, kb=kb, llm=StubTriageLLM(), tracer=tracer)

    assert result.alert_id == "lab-5760"
    assert result.triage_ok
    assert result.triage["category"] == "brute_force"
    assert result.knowledge, "no cited passage"
    assert result.knowledge[0]["origin"] == "vector"
    assert result.knowledge[0]["ref"] == "T1110"
    assert result.stop_reason == "finished"

    names = [span["name"] for span in tracer.to_dict()["spans"]]
    assert "kb.search" in names
    assert "alert.run" in names


def test_run_alert_without_knowledge_still_finishes() -> None:
    from cybersoc.agents.mocks import StubTriageLLM

    result = run_alert(ALERT, kb=EmptyKnowledgeBase(), llm=StubTriageLLM())

    assert result.knowledge == []
    assert result.stop_reason == "finished"
    assert any("no passage" in item.lower() for item in result.findings)

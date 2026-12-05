"""Triage, investigation, then RAG and KG on the Wazuh lab alert (mocks, no GPU, no Neo4j).

    python scripts/agents_evidence_demo.py

To use the real modules instead of the mocks:
    retriever -> a ``cybersoc.rag.pipeline.VectorRAG`` (see scripts/rag_demo.py for how it is built)
    graph     -> ``cybersoc.agents.graph_clients.Neo4jGraphClient.from_env()``
"""

from __future__ import annotations

from collections import defaultdict

from cybersoc.agents.graph_clients import MockGraphClient
from cybersoc.agents.investigation import RulePlanner, investigate
from cybersoc.agents.kg_agent import run_kg
from cybersoc.agents.mocks import MockRetriever, StubTriageLLM
from cybersoc.agents.rag_agent import run_rag
from cybersoc.agents.schemas import Alert
from cybersoc.agents.tools import MockToolBox
from cybersoc.agents.triage import run_triage

LAB_ALERT = {"alert_id": "1794430113.2408712", "timestamp": "2026-11-11T20:48:33.136+0000", "severity": 5,
             "rule_id": "5760", "rule_desc": "sshd: authentication failed.", "hostname": "victime-ubuntu",
             "src_ip": "192.168.56.20", "dst_ip": "192.168.56.11", "user": "root", "mitre_technique": "T1110.001"}


def main() -> None:
    alert = Alert.model_validate(LAB_ALERT)
    triage = run_triage(alert, StubTriageLLM())
    t = triage.result.model_dump()
    print(f"Triage : {t['category']} / {t['severity']} / {t['mitre']}")

    evidence = list(investigate(alert, t, MockToolBox(), RulePlanner()).evidence)
    rag = run_rag(alert, t, MockRetriever())
    kg = run_kg(alert, MockGraphClient())
    evidence += rag.evidence + kg.evidence
    print(f"RAG    : query = {rag.audit.input['query']!r}, kept {len(rag.evidence)}, rejected {len(rag.rejected)}")
    print(f"KG     : {kg.queries} queries, {kg.failed} failed\n")

    groups: dict[str, list] = defaultdict(list)
    for item in evidence:
        groups[item.origin].append(item)
    for origin in ("logs", "threat_intel", "vector", "graph"):
        print(f"[{origin}]")
        for item in groups[origin]:
            print(f"  - {item.ref}: {item.text[:110]}")


if __name__ == "__main__":
    main()

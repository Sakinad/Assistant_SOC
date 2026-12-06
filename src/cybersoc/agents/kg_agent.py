"""KG agent (week 4): facts about an alert from the Neo4j knowledge graph.

Security design: the agent never writes Cypher. It can only run the **named, parameterized,
read-only queries** of ``KG_QUERIES``, with strictly validated parameters. Evidence text is
built by this code from ids, names and numbers returned by the graph, never copied from long
free-text properties, so a poisoned node description cannot reach a prompt through it.

The queries follow ``docs/kg_schema.md`` (Karima) and still have to be validated against the
real graph. The technique used for the "groups" query is the ``attack_id`` returned by the
graph for this alert, not the raw Wazuh ``mitre_technique``: the import renames some ids
(``TECH_ALIASES``, e.g. T1562.001 -> T1685).
"""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

from pydantic import BaseModel, ConfigDict, field_validator

from cybersoc.agents.investigation import sanitize
from cybersoc.agents.schemas import AgentOutput, Alert, Evidence
from cybersoc.agents.state import SOCState

_ALERT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
_ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class AlertArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str

    @field_validator("alert_id")
    @classmethod
    def _alert_id(cls, value: str) -> str:
        if not _ALERT_ID.match(value):
            raise ValueError("invalid alert_id")
        return value


class TechniqueArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    attack_id: str

    @field_validator("attack_id")
    @classmethod
    def _attack_id(cls, value: str) -> str:
        if not _ATTACK_ID.match(value):
            raise ValueError("invalid attack_id")
        return value


@dataclass(frozen=True)
class KGQuery:
    name: str
    cypher: str
    args: type[BaseModel]
    description: str


KG_QUERIES: dict[str, KGQuery] = {q.name: q for q in (
    KGQuery(
        "technique_and_tactic",
        "MATCH (a:Alert {alert_id: $alert_id})-[:MAPPED_TO]->(t:Technique)\n"
        "OPTIONAL MATCH (t)-[:SUBTECHNIQUE_OF*0..1]->(:Technique)-[:PART_OF]->(c:Tactic)\n"
        "RETURN t.attack_id AS attack_id, t.name AS name, collect(DISTINCT c.name) AS tactics\n"
        "LIMIT 20",
        AlertArgs, "ATT&CK technique(s) and tactic(s) of an alert"),
    KGQuery(
        "groups_using_technique",
        "MATCH (g:IntrusionSet)-[:USES]->(t:Technique {attack_id: $attack_id})\n"
        "RETURN g.name AS name ORDER BY g.name LIMIT 10",
        TechniqueArgs, "Intrusion sets known to use a technique"),
    KGQuery(
        "related_alerts_by_ip",
        "MATCH (a:Alert {alert_id: $alert_id})-[:INVOLVES {role: 'src'}]->(ip:IP)"
        "<-[:INVOLVES {role: 'src'}]-(o:Alert)\n"
        "WHERE o.alert_id <> $alert_id\n"
        "RETURN o.alert_id AS alert_id, o.rule_id AS rule_id, o.rule_desc AS rule_desc, "
        "o.timestamp AS timestamp, ip.address AS ip\n"
        "ORDER BY o.timestamp DESC LIMIT 20",
        AlertArgs, "Other alerts from the same source IP"),
    KGQuery(
        "host_vulnerabilities",
        "MATCH (a:Alert {alert_id: $alert_id})-[:TRIGGERED_ON]->(h:Host)-[:HAS_VULNERABILITY]->(v:Vulnerability)\n"
        "RETURN h.hostname AS hostname, v.cve_id AS cve_id, v.cvss AS cvss ORDER BY v.cvss DESC LIMIT 10",
        AlertArgs, "Known vulnerabilities of the targeted host"),
)}


class GraphClient(Protocol):
    def run_named(self, name: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        ...


def _text(value: Any, limit: int = 80) -> str:
    return sanitize(value if value is not None else "?", limit)


@dataclass
class KGOutcome:
    evidence: list[Evidence]
    audit: list[AgentOutput]
    failed: int = 0
    queries: int = 0


def run_kg(alert: Alert, client: GraphClient, *, max_techniques: int = 2) -> KGOutcome:
    evidence: list[Evidence] = []
    audit: list[AgentOutput] = []
    state = {"failed": 0, "queries": 0}

    def query(name: str, params: dict[str, Any]) -> Optional[list[dict[str, Any]]]:
        started = time.perf_counter()
        state["queries"] += 1
        rows: Optional[list[dict[str, Any]]] = None
        error: Optional[str] = None
        try:
            rows = list(client.run_named(name, params))
        except Exception as exc:        # graph down, bad data, invalid parameter: keep going
            state["failed"] += 1
            error = sanitize(f"{type(exc).__name__}: {exc}", 200)
        audit.append(AgentOutput(
            agent_name="kg",
            input={"query": name, "params": params},
            output={"ok": error is None, "rows": None if rows is None else len(rows), "error": error},
            tool_calls=[{"tool": name, "args": params, "ok": error is None}],
            model=type(client).__name__,
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
        ))
        return rows

    def add(ref: str, title: str, text: str, facts: dict[str, Any]) -> None:
        evidence.append(Evidence(origin="graph", ref=_text(ref, 60), title=_text(title, 120),
                                 text=text[:500], source_type="kg", facts=facts))

    by_alert = {"alert_id": alert.alert_id}

    # 1. technique and tactic of the alert
    techniques = query("technique_and_tactic", by_alert) or []
    for row in techniques:
        tactics = ", ".join(_text(t, 40) for t in (row.get("tactics") or [])) or "unknown"
        add(str(row.get("attack_id")), _text(row.get("name")),
            f"Alert is mapped to {_text(row.get('attack_id'))} ({_text(row.get('name'))}); tactic(s): {tactics}.",
            {"kind": "technique", "attack_id": _text(row.get("attack_id"), 20),
             "tactics": [_text(t, 40) for t in (row.get("tactics") or [])]})

    # 2. groups known to use those techniques (id taken from the graph, not from Wazuh)
    for row in techniques[:max_techniques]:
        attack_id = str(row.get("attack_id") or "")
        groups = query("groups_using_technique", {"attack_id": attack_id}) or []
        if groups:
            names = ", ".join(_text(g.get("name"), 60) for g in groups)
            add(attack_id, f"Groups using {_text(attack_id)}", f"Groups known to use {_text(attack_id)}: {names}.",
                {"kind": "groups", "attack_id": _text(attack_id, 20), "count": len(groups)})

    # 3. other alerts from the same source IP
    related = query("related_alerts_by_ip", by_alert) or []
    if related:
        ip = _text(related[0].get("ip"))
        counts = Counter(_text(x.get("rule_id"), 20) for x in related)
        rules = ", ".join(f"rule {r} x{n}" for r, n in counts.most_common(5))
        add(ip, f"Alerts from {ip}", f"{len(related)} other alert(s) share the source IP {ip}: {rules}.",
            {"kind": "same_source_alerts", "count": len(related), "rule_counts": dict(counts)})

    # 4. known vulnerabilities of the targeted host
    vulns = query("host_vulnerabilities", by_alert) or []
    if vulns:
        host = _text(vulns[0].get("hostname"))
        listing = ", ".join(f"{_text(v.get('cve_id'), 30)} (CVSS {_text(v.get('cvss'), 8)})" for v in vulns)
        scores = []
        for v in vulns:
            try:
                scores.append(float(v.get("cvss")))
            except (TypeError, ValueError):
                pass
        add(host, f"Vulnerabilities of {host}", f"Host {host} has {len(vulns)} known vulnerabilit"
                                                 f"{'y' if len(vulns) == 1 else 'ies'}: {listing}.",
            {"kind": "vulnerabilities", "count": len(vulns), "max_cvss": max(scores) if scores else None})

    audit.append(AgentOutput(
        agent_name="kg",
        input={"alert_id": alert.alert_id},
        output={"queries": state["queries"], "failed": state["failed"], "evidence": len(evidence)},
        model=type(client).__name__,
    ))
    return KGOutcome(evidence=evidence, audit=audit, failed=state["failed"], queries=state["queries"])


def make_kg_node(client: GraphClient, **kwargs: Any) -> Callable[[SOCState], dict]:
    def kg_node(state: SOCState) -> dict:
        outcome = run_kg(Alert.model_validate(state["alert"]), client, **kwargs)
        return {"evidence": [item.model_dump() for item in outcome.evidence],
                "audit": [entry.model_dump() for entry in outcome.audit]}

    return kg_node

"""Graph clients for the KG agent: an in-memory mock and the real Neo4j client.

Both implement ``run_named(name, params)`` over the fixed catalogue ``KG_QUERIES``.
``Neo4jGraphClient`` opens **read-only** sessions and only ever sends catalogue queries.
It is unit-tested with a fake driver; it has not been run against a live Neo4j yet.
"""

from __future__ import annotations

import os
from typing import Any, Optional

from cybersoc.agents.kg_agent import KG_QUERIES
from cybersoc.agents.tools import build_lab_data

DEFAULT_TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1110.001": ("Password Guessing", ["Credential Access"]),
    "T1078": ("Valid Accounts", ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"]),
    "T1136": ("Create Account", ["Persistence"]),
    "T1548": ("Abuse Elevation Control Mechanism", ["Privilege Escalation", "Defense Evasion"]),
}
DEFAULT_GROUPS = {"T1110.001": ["mock-group-1", "mock-group-2"], "T1078": ["mock-group-2"]}
DEFAULT_VULNERABILITIES = {"victime-ubuntu": [("CVE-2021-4034", 7.8)]}


def _validated(name: str, params: dict[str, Any]) -> dict[str, Any]:
    spec = KG_QUERIES.get(name)
    if spec is None:
        raise ValueError(f"unknown query: {name!r}")
    return spec.args.model_validate(params or {}).model_dump()


class MockGraphClient:
    """In-memory stand-in with the same answers shape as the Cypher catalogue."""

    def __init__(self, alerts: Optional[list[dict]] = None,
                 techniques: Optional[dict[str, tuple[str, list[str]]]] = None,
                 groups: Optional[dict[str, list[str]]] = None,
                 vulnerabilities: Optional[dict[str, list[tuple[str, float]]]] = None,
                 aliases: Optional[dict[str, str]] = None) -> None:
        self.alerts = alerts if alerts is not None else build_lab_data().alerts
        self.techniques = techniques if techniques is not None else DEFAULT_TECHNIQUES
        self.groups = groups if groups is not None else DEFAULT_GROUPS
        self.vulnerabilities = vulnerabilities if vulnerabilities is not None else DEFAULT_VULNERABILITIES
        self.aliases = aliases or {}          # Wazuh id -> id stored in the graph (TECH_ALIASES)
        self.calls: list[tuple[str, dict]] = []

    def _alert(self, alert_id: str) -> Optional[dict]:
        return next((a for a in self.alerts if a["alert_id"] == alert_id), None)

    def run_named(self, name: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        clean = _validated(name, params)
        self.calls.append((name, clean))
        if name == "technique_and_tactic":
            alert = self._alert(clean["alert_id"])
            raw = alert.get("mitre_technique") if alert else None
            tid = self.aliases.get(raw, raw) if raw else None
            if tid not in self.techniques:
                return []
            title, tactics = self.techniques[tid]
            return [{"attack_id": tid, "name": title, "tactics": list(tactics)}]
        if name == "groups_using_technique":
            return [{"name": n} for n in sorted(self.groups.get(clean["attack_id"], []))[:10]]
        if name == "related_alerts_by_ip":
            alert = self._alert(clean["alert_id"])
            if not alert or not alert.get("src_ip"):
                return []
            rows = [a for a in self.alerts
                    if a["alert_id"] != alert["alert_id"] and a.get("src_ip") == alert["src_ip"]]
            rows.sort(key=lambda a: a["timestamp"], reverse=True)
            return [{"alert_id": a["alert_id"], "rule_id": a["rule_id"], "rule_desc": a["rule_desc"],
                     "timestamp": a["timestamp"], "ip": alert["src_ip"]} for a in rows[:20]]
        if name == "host_vulnerabilities":
            alert = self._alert(clean["alert_id"])
            host = alert.get("hostname") if alert else None
            vulns = sorted(self.vulnerabilities.get(host, []), key=lambda v: -v[1])[:10]
            return [{"hostname": host, "cve_id": cve, "cvss": cvss} for cve, cvss in vulns]
        raise ValueError(f"unknown query: {name!r}")


class Neo4jGraphClient:
    """Real client. Sends only catalogue queries, in read-only sessions.

    Use a Neo4j account with the *reader* role, and set a server-side transaction timeout.
    """

    def __init__(self, uri: str, user: str, password: str, *, database: Optional[str] = None,
                 driver: Any = None) -> None:
        if driver is None:
            from neo4j import GraphDatabase      # imported lazily: only needed for the real graph
            driver = GraphDatabase.driver(uri, auth=(user, password))
        self._driver = driver
        self._database = database

    @classmethod
    def from_env(cls) -> "Neo4jGraphClient":
        """Same variables as ``kg/config.py`` and ``.env.example``."""
        password = os.environ.get("NEO4J_PASSWORD")
        if not password:
            raise RuntimeError("NEO4J_PASSWORD is not set")
        return cls(os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
                   os.environ.get("NEO4J_USER", "neo4j"), password)

    def run_named(self, name: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        clean = _validated(name, params)          # refuses anything unexpected before touching the database
        with self._driver.session(database=self._database, default_access_mode="READ") as session:
            return [record.data() for record in session.run(KG_QUERIES[name].cypher, clean)]

    def close(self) -> None:
        self._driver.close()

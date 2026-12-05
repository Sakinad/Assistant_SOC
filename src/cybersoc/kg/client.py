"""Accès en lecture seule au Knowledge Graph (Karima).

Règles de sécurité (voir docs/agents_workflow.md) :

* **aucune requête n'est générée par un LLM** : toutes les requêtes Cypher sont des
  constantes de ce fichier, les valeurs passent par des paramètres (jamais de texte
  collé dans la requête) ;
* toutes les requêtes passent par une **transaction de lecture** (``execute_read``) ;
* tout texte venant du graphe (descriptions de règles, noms...) est **non fiable** :
  il est nettoyé et tronqué avant d'être donné à un modèle.

Les faits renvoyés par :func:`context_to_evidence` ont exactement les champs de
``cybersoc.agents.schemas.Evidence`` (``origin="graph"``). :func:`format_context` les
numérote ``[K1]``, ``[K2]``... comme prévu dans ``docs/week4_pipeline_rag.md``.

Essai rapide sur ton graphe (depuis la racine du dépôt, PowerShell) ::

    $env:PYTHONPATH = "src"
    python -m cybersoc.kg.client ID_D_UNE_ALERTE
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

from neo4j import GraphDatabase

# --------------------------------------------------------------------------
# Requêtes (lecture seule, paramétrées). Source de vérité : docs/kg_schema.md
# --------------------------------------------------------------------------
Q_ALERT = (
    "MATCH (a:Alert {alert_id:$id}) "
    "OPTIONAL MATCH (a)-[:TRIGGERED_ON]->(h:Host) "
    "RETURN a{.*} AS alert, h.hostname AS hostname, h.criticality AS criticality"
)
Q_IPS = (
    "MATCH (:Alert {alert_id:$id})-[r:INVOLVES]->(i:IP) "
    "RETURN i.address AS address, i.is_internal AS is_internal, r.role AS role "
    "ORDER BY role, address"
)
Q_USERS = (
    "MATCH (:Alert {alert_id:$id})-[:INVOLVES]->(u:User) "
    "RETURN u.username AS username ORDER BY username"
)
Q_ALERT_TECHNIQUE = (
    "MATCH (:Alert {alert_id:$id})-[:MAPPED_TO]->(t:Technique) "
    "RETURN t.attack_id AS attack_id ORDER BY attack_id"
)
# Alertes liées = même IP SOURCE (role 'src'). On n'utilise pas l'IP cible : dans le
# laboratoire, presque toutes les alertes visent la même machine (bruit).
Q_RELATED_BY_SRC = (
    "MATCH (:Alert {alert_id:$id})-[:INVOLVES {role:'src'}]->(:IP)"
    "<-[:INVOLVES {role:'src'}]-(o:Alert) "
    "WHERE o.alert_id <> $id "
    "RETURN DISTINCT o.alert_id AS alert_id, o.rule_desc AS rule_desc, "
    "o.timestamp AS ts, o.severity AS severity "
    "ORDER BY ts DESC LIMIT $limit"
)
Q_SRC_TECHNIQUES = (
    "MATCH (:Alert {alert_id:$id})-[:INVOLVES {role:'src'}]->(:IP)"
    "<-[:INVOLVES {role:'src'}]-(o:Alert)-[:MAPPED_TO]->(t:Technique) "
    "RETURN t.attack_id AS attack_id, t.name AS name, count(DISTINCT o) AS alerts "
    "ORDER BY alerts DESC, attack_id LIMIT 10"
)
Q_HOST_ALERT_COUNT = (
    "MATCH (:Host {hostname:$host})<-[:TRIGGERED_ON]-(o:Alert) RETURN count(o) AS n"
)
Q_HOST_VULNS = (
    "MATCH (:Host {hostname:$host})-[:HAS_VULNERABILITY]->(v:Vulnerability) "
    "RETURN v.cve_id AS cve_id, v.cvss AS cvss, v.description AS description "
    "ORDER BY cvss DESC LIMIT 5"
)
Q_TECHNIQUE = (
    "MATCH (t:Technique {attack_id:$id}) "
    "OPTIONAL MATCH (t)-[:PART_OF]->(c:Tactic) "
    "OPTIONAL MATCH (t)-[:SUBTECHNIQUE_OF]->(p:Technique) "
    "RETURN t.attack_id AS attack_id, t.name AS name, t.description AS description, "
    "collect(DISTINCT c.name) AS tactics, p.attack_id AS parent_id, p.name AS parent_name"
)
Q_GROUPS = (
    "MATCH (g:IntrusionSet)-[:USES]->(x:Technique) WHERE x.attack_id IN $ids "
    "RETURN DISTINCT g.name AS name ORDER BY name"
)
Q_MALWARE = (
    "MATCH (m:Malware)-[:USES]->(x:Technique) WHERE x.attack_id IN $ids "
    "RETURN DISTINCT m.name AS name ORDER BY name"
)
Q_CRITICALITY = "MATCH (h:Host {hostname:$host}) RETURN h.criticality AS criticality"

ALL_QUERIES = (
    Q_ALERT, Q_IPS, Q_USERS, Q_ALERT_TECHNIQUE, Q_RELATED_BY_SRC, Q_SRC_TECHNIQUES,
    Q_HOST_ALERT_COUNT, Q_HOST_VULNS, Q_TECHNIQUE, Q_GROUPS, Q_MALWARE, Q_CRITICALITY,
)

CRITICALITY_LEVELS = ("low", "medium", "high", "critical")
DEFAULT_CRITICALITY = "medium"

# --------------------------------------------------------------------------
# Nettoyage du texte venant du graphe (données non fiables)
# --------------------------------------------------------------------------
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")


def clean_text(value: Any, max_len: int = 300) -> str:
    """Aplatit, nettoie et tronque un texte (retire citations ATT&CK et liens Markdown)."""
    if value is None:
        return ""
    text = _CONTROL.sub(" ", str(value))
    text = _CITATION.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


class KnowledgeGraph:
    """Client Neo4j en lecture seule. Toutes les méthodes renvoient des dict/listes JSON."""

    def __init__(self, uri: str, user: str, password: str, *,
                 database: str | None = None, driver: Any = None) -> None:
        self._driver = driver or GraphDatabase.driver(uri, auth=(user, password))
        self._database = database

    @classmethod
    def from_settings(cls) -> KnowledgeGraph:
        """Lit NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD dans le .env (cybersoc.config)."""
        from cybersoc.config import get_settings

        s = get_settings()
        return cls(s.neo4j_uri, s.neo4j_user, s.neo4j_password)

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> KnowledgeGraph:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---------------------------------------------------------------- interne
    def _read(self, query: str, **params: Any) -> list[dict[str, Any]]:
        """Exécute UNE requête dans une transaction de lecture."""
        def work(tx: Any) -> list[dict[str, Any]]:
            return [record.data() for record in tx.run(query, params)]

        kwargs = {"database": self._database} if self._database else {}
        with self._driver.session(**kwargs) as session:
            return session.execute_read(work)

    # ----------------------------------------------------------------- public
    def get_asset_criticality(self, hostname: str) -> str:
        """low | medium | high | critical (défaut : medium si inconnu ou non renseigné)."""
        rows = self._read(Q_CRITICALITY, host=hostname)
        value = str(rows[0]["criticality"]).lower() if rows and rows[0]["criticality"] else ""
        return value if value in CRITICALITY_LEVELS else DEFAULT_CRITICALITY

    def get_technique(self, attack_id: str | None, *, max_names: int = 10) -> dict | None:
        """Technique ATT&CK : tactiques, parent, groupes et malwares qui l'utilisent."""
        if not attack_id:
            return None
        rows = self._read(Q_TECHNIQUE, id=attack_id)
        if not rows:
            return None
        t = rows[0]
        ids = [t["attack_id"]] + ([t["parent_id"]] if t.get("parent_id") else [])
        groups = [r["name"] for r in self._read(Q_GROUPS, ids=ids)]
        malware = [r["name"] for r in self._read(Q_MALWARE, ids=ids)]
        return {
            "attack_id": t["attack_id"],
            "name": clean_text(t["name"], 120),
            "description": clean_text(t.get("description"), 300),
            "tactics": [clean_text(c, 60) for c in sorted(t.get("tactics") or [])],
            "parent": ({"attack_id": t["parent_id"], "name": clean_text(t["parent_name"], 120)}
                       if t.get("parent_id") else None),
            "intrusion_sets_total": len(groups),
            "intrusion_sets": [clean_text(g, 80) for g in groups[:max_names]],
            "malware_total": len(malware),
            "malware": [clean_text(m, 80) for m in malware[:max_names]],
        }

    def get_context_for_alert(self, alert_id: str, *, max_related: int = 10) -> dict | None:
        """Tout ce que le graphe sait autour d'une alerte. ``None`` si l'alerte est inconnue."""
        rows = self._read(Q_ALERT, id=alert_id)
        if not rows:
            return None
        head = rows[0]
        raw = head.get("alert") or {}
        hostname = head.get("hostname")

        tech_ids = [r["attack_id"] for r in self._read(Q_ALERT_TECHNIQUE, id=alert_id)]
        # On prend l'attack_id du GRAPHE (pas mitre_technique de l'alerte : renommages ATT&CK).
        technique = self.get_technique(tech_ids[0]) if tech_ids else None

        related = [
            {"alert_id": r["alert_id"], "rule_desc": clean_text(r["rule_desc"], 160),
             "timestamp": r["ts"], "severity": r["severity"]}
            for r in self._read(Q_RELATED_BY_SRC, id=alert_id, limit=max_related)
        ]
        host: dict[str, Any] | None = None
        vulns: list[dict] = []
        if hostname:
            n = self._read(Q_HOST_ALERT_COUNT, host=hostname)
            crit = head.get("criticality")
            crit = str(crit).lower() if crit else ""
            host = {
                "hostname": hostname,
                "criticality": crit if crit in CRITICALITY_LEVELS else DEFAULT_CRITICALITY,
                "alerts_on_host": n[0]["n"] if n else 0,
            }
            vulns = [{"cve_id": r["cve_id"], "cvss": r["cvss"],
                      "description": clean_text(r["description"], 200)}
                     for r in self._read(Q_HOST_VULNS, host=hostname)]
        return {
            "alert": {
                "alert_id": raw.get("alert_id", alert_id),
                "timestamp": raw.get("timestamp"),
                "severity": raw.get("severity"),
                "rule_id": raw.get("rule_id"),
                "rule_desc": clean_text(raw.get("rule_desc"), 200),
                "mitre_raw": raw.get("mitre_raw"),
            },
            "host": host,
            "ips": [{"address": r["address"], "role": r["role"], "is_internal": r["is_internal"]}
                    for r in self._read(Q_IPS, id=alert_id)],
            "users": [clean_text(r["username"], 64) for r in self._read(Q_USERS, id=alert_id)],
            "technique": technique,
            "related_alerts": related,
            "source_ip_techniques": [
                {"attack_id": r["attack_id"], "name": clean_text(r["name"], 120),
                 "alerts": r["alerts"]}
                for r in self._read(Q_SRC_TECHNIQUES, id=alert_id)
            ],
            "vulnerabilities": vulns,
        }


# --------------------------------------------------------------------------
# Contexte -> preuves pour les agents / le RAG hybride
# --------------------------------------------------------------------------
def _evidence(ref: str, title: str, text: str, source_type: str) -> dict:
    """Mêmes champs que ``cybersoc.agents.schemas.Evidence`` (origin = graph)."""
    return {"origin": "graph", "ref": ref, "title": title, "text": text,
            "score": None, "source_type": source_type, "chunk_id": None}


def context_to_evidence(ctx: dict) -> list[dict]:
    """Transforme le contexte d'une alerte en faits courts, prêts pour un prompt."""
    items: list[dict] = []
    host = ctx.get("host")
    if host:
        text = (f"Criticality {host['criticality']}; {host['alerts_on_host']} alert(s) "
                f"recorded on this host.")
        items.append(_evidence(host["hostname"], f"Host {host['hostname']}", text, "kg_host"))

    tech = ctx.get("technique")
    if tech:
        text = f"Tactics: {', '.join(tech['tactics']) or 'unknown'}."
        if tech["parent"]:
            text += f" Sub-technique of {tech['parent']['attack_id']} {tech['parent']['name']}."
        if tech["description"]:
            text += f" {tech['description']}"
        if tech["intrusion_sets"]:
            text += (f" Used by {tech['intrusion_sets_total']} intrusion set(s), e.g. "
                     f"{', '.join(tech['intrusion_sets'][:5])}.")
        if tech["malware"]:
            text += (f" Used by {tech['malware_total']} malware/tool(s), e.g. "
                     f"{', '.join(tech['malware'][:5])}.")
        items.append(_evidence(tech["attack_id"], f"{tech['attack_id']} {tech['name']}",
                               text, "kg_technique"))

    src = [i["address"] for i in ctx.get("ips", []) if i.get("role") == "src"]
    profile = ctx.get("source_ip_techniques") or []
    if src and profile:
        listing = "; ".join(f"{p['attack_id']} {p['name']} ({p['alerts']} alert(s))"
                            for p in profile[:5])
        items.append(_evidence(src[0], f"Behaviour of source IP {src[0]}",
                               f"Techniques seen from this IP: {listing}.", "kg_source_ip"))

    related = ctx.get("related_alerts") or []
    if related and src:
        listing = "; ".join(f"{r['rule_desc']} ({str(r['timestamp'] or '')[:19]})"
                            for r in related[:5])
        items.append(_evidence(src[0], f"Other alerts from {src[0]}",
                               f"{len(related)} other alert(s), latest: {listing}.", "kg_alerts"))

    vulns = ctx.get("vulnerabilities") or []
    if vulns and host:
        listing = "; ".join(f"{v['cve_id']} (CVSS {v['cvss']})" for v in vulns)
        items.append(_evidence(host["hostname"], f"Known vulnerabilities of {host['hostname']}",
                               listing + ".", "kg_vulnerability"))
    return items


def format_context(evidence: list[dict]) -> str:
    """Texte numéroté [K1], [K2]... à insérer dans le contexte d'un prompt."""
    return "\n".join(f"[K{i}] {e['title']}: {e['text']}" for i, e in enumerate(evidence, 1))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage : python -m cybersoc.kg.client ALERT_ID")
    with KnowledgeGraph.from_settings() as kg:
        context = kg.get_context_for_alert(sys.argv[1])
    if context is None:
        sys.exit(f"Alerte introuvable dans le graphe : {sys.argv[1]}")
    print(json.dumps(context, indent=2, ensure_ascii=False, default=str))
    print("\n--- texte pour le prompt ---")
    print(format_context(context_to_evidence(context)))

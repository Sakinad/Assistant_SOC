"""Génère le jeu de questions d'évaluation du Graph-RAG (réponses tirées de MITRE ATT&CK).

Les réponses attendues viennent du fichier officiel MITRE (source INDÉPENDANTE de Neo4j),
avec les mêmes filtres que kg/import_attack.py (objets révoqués ou obsolètes ignorés).
Les questions « alerte » utilisent data/alerts_sample.json (Sakina) et la table TECH_ALIASES.

Usage (racine du dépôt) :
    python kg/make_kg_questions.py
Écrit evaluation/data/kg_questions.jsonl (graine fixe : même fichier à chaque exécution).
"""
import json
import random
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
       "master/enterprise-attack/enterprise-attack.json")
ALERTS = ROOT / "data" / "alerts_sample.json"
OUT = ROOT / "evaluation" / "data" / "kg_questions.jsonl"
ALIASES = {"T1562.001": "T1685"}        # même table que kg/import_alerts.py
LAB = ["T1110.001", "T1078", "T1548.003", "T1136", "T1531", "T1685", "T1565.001", "T1110"]
SEED = 42


def ext_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")


def load_attack():
    objs = requests.get(URL, timeout=180).json()["objects"]
    active = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactic_name = {o["x_mitre_shortname"]: o["name"] for o in active if o["type"] == "x-mitre-tactic"}
    tech, stix = {}, {}
    for o in active:
        if o["type"] == "attack-pattern":
            tid = ext_id(o)
            tactics = sorted({tactic_name[p["phase_name"]] for p in o.get("kill_chain_phases", [])
                              if p["phase_name"] in tactic_name})
            tech[tid] = {"name": o["name"], "tactics": tactics, "parent": None, "groups": set()}
            stix[o["id"]] = ("tech", tid)
        elif o["type"] == "intrusion-set":
            stix[o["id"]] = ("group", o["name"])
    for o in active:
        if o["type"] != "relationship":
            continue
        s, t = stix.get(o["source_ref"]), stix.get(o["target_ref"])
        if not s or not t:
            continue
        if o["relationship_type"] == "subtechnique-of" and s[0] == "tech" and t[0] == "tech":
            tech[s[1]]["parent"] = t[1]
        elif o["relationship_type"] == "uses" and s[0] == "group" and t[0] == "tech":
            tech[t[1]]["groups"].add(s[1])
    return tech


def groups_of(tech, tid):
    """Groupes de la technique ET de sa technique parente (même logique que le client KG)."""
    names = set(tech[tid]["groups"])
    if tech[tid]["parent"]:
        names |= tech[tech[tid]["parent"]]["groups"]
    return names


def main():
    rnd = random.Random(SEED)
    print("Téléchargement d'ATT&CK...")
    tech = load_attack()
    lab = [t for t in LAB if t in tech]
    others = sorted(t for t in tech if t not in LAB)
    subs = sorted(t for t in tech if tech[t]["parent"])
    questions = []

    def add(qtype, question, expected, match, params, needs_graph=False):
        questions.append({"id": f"kg-{len(questions) + 1:02d}", "task": "kg", "type": qtype,
                          "question": question, "expected": expected, "match": match,
                          "needs_graph": needs_graph, "params": params})

    for tid in lab + rnd.sample([t for t in others if tech[t]["tactics"]], 4):
        add("tactic", f"Which MITRE ATT&CK tactic(s) does technique {tid} belong to? List all of them.",
            tech[tid]["tactics"], "set", {"attack_id": tid})
    for tid in lab[:4] + rnd.sample(others, 4):
        add("name", f"What is the name of MITRE ATT&CK technique {tid}?",
            [tech[tid]["name"]], "exact", {"attack_id": tid})
    for tid in ["T1110.001", "T1548.003"] + rnd.sample([s for s in subs if s not in LAB], 4):
        add("parent", f"Which technique is the parent of sub-technique {tid}? Answer with its ID.",
            [tech[tid]["parent"]], "exact", {"attack_id": tid})
    rich = [t for t in others if len(groups_of(tech, t)) >= 3]
    for tid in ["T1110.001", "T1548.003"] + rnd.sample(rich, 6):
        add("groups", f"Name intrusion sets known to use technique {tid} (or its parent technique).",
            sorted(groups_of(tech, tid)), "subset", {"attack_id": tid})

    if ALERTS.exists():
        alerts = json.loads(ALERTS.read_text(encoding="utf-8"))
        seen = set()
        for a in alerts:
            raw = a.get("mitre_technique")
            tid = ALIASES.get(raw, raw)
            if tid and tid in tech and tid not in seen:
                seen.add(tid)
                add("alert_technique",
                    f"In the knowledge graph, which ATT&CK technique is alert {a['alert_id']} "
                    f"(rule: {a['rule_desc']}) mapped to? Answer with its ID.",
                    [tid], "exact", {"alert_id": str(a["alert_id"])}, needs_graph=True)
    else:
        print(f"ATTENTION : {ALERTS} introuvable, questions « alerte » ignorées.", file=sys.stderr)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8") as f:
        for q in questions:
            f.write(json.dumps(q, ensure_ascii=False) + "\n")
    by_type = {}
    for q in questions:
        by_type[q["type"]] = by_type.get(q["type"], 0) + 1
    print(f"{len(questions)} questions écrites dans {OUT}\n  {by_type}")


if __name__ == "__main__":
    main()

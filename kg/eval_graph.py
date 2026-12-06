"""Évalue le Graph-RAG (SANS modèle de langage) : le graphe renvoie-t-il les bons faits ?

Pour chaque question de evaluation/data/kg_questions.jsonl, on interroge le client KG
(src/cybersoc/kg/client.py) et on compare à la réponse MITRE. Mesures : justesse par type
avec intervalle de confiance à 95 % (Wilson, comme evaluation/evaluate.py) et latence.

Usage (racine du dépôt, Neo4j démarré) :
    $env:PYTHONPATH = "src"
    python kg/eval_graph.py
Écrit results/kg_eval.json et results/kg_eval_predictions.jsonl.
"""
import json
import math
import statistics
import time
from collections import defaultdict
from pathlib import Path

from cybersoc.kg.client import KnowledgeGraph

ROOT = Path(__file__).resolve().parent.parent
QUESTIONS = ROOT / "evaluation" / "data" / "kg_questions.jsonl"
OUT_JSON = ROOT / "results" / "kg_eval.json"
OUT_PRED = ROOT / "results" / "kg_eval_predictions.jsonl"


def norm(values):
    return {str(v).strip().lower() for v in values}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def answer(kg, q):
    """Réponse du graphe : liste de valeurs (vide si le graphe ne sait pas)."""
    p = q["params"]
    if q["type"] == "alert_technique":
        ctx = kg.get_context_for_alert(p["alert_id"])
        return [ctx["technique"]["attack_id"]] if ctx and ctx["technique"] else []
    tech = kg.get_technique(p["attack_id"])
    if not tech:
        return []
    if q["type"] == "tactic":
        return tech["tactics"]
    if q["type"] == "name":
        return [tech["name"]]
    if q["type"] == "parent":
        return [tech["parent"]["attack_id"]] if tech["parent"] else []
    if q["type"] == "groups":
        return tech["intrusion_sets"]
    return []


def correct(pred, expected, match):
    got, gold = norm(pred), norm(expected)
    if not got:
        return False
    if match == "set":
        return got == gold
    if match == "subset":
        return got <= gold
    return got == gold          # exact


def main():
    questions = [json.loads(line) for line in QUESTIONS.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
    rows, lat = [], []
    with KnowledgeGraph.from_settings() as kg:
        for q in questions:
            t0 = time.perf_counter()
            try:
                pred, error = answer(kg, q), None
            except Exception as exc:          # une panne ne doit pas arrêter l'évaluation
                pred, error = [], f"{type(exc).__name__}: {exc}"
            ms = (time.perf_counter() - t0) * 1000
            ok = error is None and correct(pred, q["expected"], q["match"])
            lat.append(ms)
            rows.append({"id": q["id"], "type": q["type"], "ok": ok, "predicted": pred,
                         "expected": q["expected"], "latency_ms": round(ms, 1), "error": error})

    per_type = defaultdict(list)
    for r in rows:
        per_type[r["type"]].append(r["ok"])
    summary = {}
    print(f"\n{'type':18} {'n':>3} {'justesse':>9}   IC 95 %")
    for t, oks in list(per_type.items()) + [("TOTAL", [r["ok"] for r in rows])]:
        k, n = sum(oks), len(oks)
        lo, hi = wilson(k, n)
        summary[t] = {"n": n, "correct": k, "accuracy": round(k / n, 3),
                      "ci95": [round(lo, 3), round(hi, 3)]}
        print(f"{t:18} {n:>3} {k / n:>8.0%}   [{lo:.0%} - {hi:.0%}]")
    lat_stats = {"mean_ms": round(statistics.mean(lat), 1), "median_ms": round(statistics.median(lat), 1),
                 "p95_ms": round(sorted(lat)[max(0, math.ceil(0.95 * len(lat)) - 1)], 1)}
    print(f"\nLatence par question : moyenne {lat_stats['mean_ms']} ms, "
          f"médiane {lat_stats['median_ms']} ms, p95 {lat_stats['p95_ms']} ms")

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"accuracy": summary, "latency": lat_stats}, indent=2),
                        encoding="utf-8")
    OUT_PRED.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
                        encoding="utf-8")
    bad = [r for r in rows if not r["ok"]]
    if bad:
        print(f"\n{len(bad)} question(s) ratée(s) (détail dans {OUT_PRED.name}) :")
        for r in bad[:8]:
            print(f"  {r['id']} [{r['type']}] attendu={r['expected'][:3]} obtenu={r['predicted'][:3]}"
                  + (f" ERREUR {r['error']}" if r["error"] else ""))


if __name__ == "__main__":
    main()

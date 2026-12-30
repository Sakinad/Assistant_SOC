"""Démo finale — un incident de bout en bout, sans GPU ni dépendance réseau.

    python scripts/demo_finale.py

Dix étapes, trois minutes de lecture. Chaque étape affiche ce qui est réel
(corpus 7 148 passages, règle Wazuh, journal chaîné) et ce qui est simulé
(triage `stub`, outils mockés).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from cybersoc.api.app import create_app  # noqa: E402
from cybersoc.api.service import build_default_service  # noqa: E402

ALERT = {
    "alert_id": "lab-5760",
    "hostname": "victime-ubuntu",
    "severity": 10,
    "rule_id": "5760",
    "rule_desc": "sshd: authentication failed.",
    "src_ip": "192.168.56.20",
    "user": "root",
}

_started = time.perf_counter()


def step(number: int, title: str) -> None:
    print(f"\n[{time.perf_counter() - _started:5.1f}s] {number}. {title}")
    print("-" * 72)


def main() -> int:
    step(1, "Santé du service")
    service = build_default_service()
    client = TestClient(create_app(service, token=""))
    health = client.get("/health").json()
    print(json.dumps(health, ensure_ascii=False))

    step(2, "Alerte Wazuh reçue (règle 5760, niveau 10)")
    print(json.dumps(ALERT, ensure_ascii=False))

    step(3, "POST /alerts — triage, recherche, risque, action")
    started = time.perf_counter()
    run = client.post("/alerts", json=ALERT).json()
    print(f"thread_id={run['thread_id']}  status={run['status']}  mode={run['mode']}")
    triage = run.get("triage") or {}
    print(
        f"triage : {triage.get('category')} / {triage.get('severity')} "
        f"/ {triage.get('mitre')}"
    )

    step(4, "Passages cités par la recherche")
    for item in run.get("knowledge", [])[:3]:
        print(
            f"  [{item['index']}] {item['ref']} ({item['source_type']}) "
            f"score={item['score']} — {item['title']}"
        )

    step(5, "Explication composée")
    print(run.get("explanation"))

    step(6, "Risque et action proposée")
    risk = run.get("risk") or {}
    action = run.get("proposed_action") or {}
    print(f"risque : {risk.get('score')}/100 ({risk.get('level')})")
    print(f"action : {action.get('action_type')} sur {action.get('target')}")
    print(f"approbation requise : {action.get('requires_approval')}")

    step(7, "Décision humaine — POST /alerts/{id}/decision")
    decision = {"decision": "approved", "approver": "analyste", "comment": "démo"}
    finished = client.post(
        f"/alerts/{run['thread_id']}/decision", json=decision
    ).json()
    print(f"status={finished['status']}  approval={finished.get('approval')}")

    step(8, "Exécution en sandbox")
    print(json.dumps(finished.get("execution_result"), ensure_ascii=False))

    step(9, "Journal d'audit chaîné")
    audit = finished.get("audit") or []
    print(f"{len(audit)} entrées")
    for entry in audit[-3:]:
        print("  ", json.dumps(entry, ensure_ascii=False)[:150])

    step(10, "Ce que la démo ne montre pas")
    print(
        "  - le triage est un classifieur factice (mode=stub) ; le modèle réel\n"
        "    Qwen/Phi se branche au même endroit ;\n"
        "  - le retrieval utilisé ici est BM25 hors ligne ; l'index Chroma\n"
        "    (7 148 vecteurs, bge-small) prend le relais avec --vector ;\n"
        "  - les outils SOC (IP, logs, corrélation) sont mockés ; Wazuh réel\n"
        "    passe par la normalisation de Sakina."
    )

    elapsed = time.perf_counter() - _started
    print(f"\nFin de la démo — {elapsed:.1f} s, décision prise en "
          f"{(time.perf_counter() - started) * 1000:.0f} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""One alert through the whole SOC workflow, backed by the real corpus.

Chayma's workflow expects a ``retriever``; Maroua's corpus and retrieval layer
provide one. This script wires the two and prints what the analyst receives:
a classification, cited passages, a risk score and a pending approval request.

    python scripts/alert_rag_demo.py
    python scripts/alert_rag_demo.py --alert lab-550 --top-k 3
    python scripts/alert_rag_demo.py --json results/week8_alert_rag_demo.json

The model and the SOC tools are stubs (no GPU, no Wazuh), but the knowledge base
is the real one: ``data/processed/chunks.jsonl``, 7 148 passages. Retrieval is
BM25 here so the demo runs without the embedding index; in production
``VectorKnowledgeBase`` plugs the same protocol into ``VectorRAG``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

DEFAULT_CHUNKS = PROJECT_ROOT / "data" / "processed" / "chunks.jsonl"
DEFAULT_OUT = PROJECT_ROOT / "results" / "week8_alert_rag_demo.json"

#: Three alerts of the Wazuh lab (wazuh/attack-log.md).
ALERTS: dict[str, dict[str, Any]] = {
    "lab-5760": {
        "alert_id": "lab-5760",
        "hostname": "victime-ubuntu",
        "timestamp": "2026-11-11T20:49:43+0000",
        "severity": 10,
        "rule_id": "5760",
        "rule_desc": "sshd: authentication failed.",
        "src_ip": "192.168.56.20",
        "user": "root",
    },
    "lab-5902": {
        "alert_id": "lab-5902",
        "hostname": "victime-ubuntu",
        "timestamp": "2026-11-11T21:02:10+0000",
        "severity": 8,
        "rule_id": "5902",
        "rule_desc": "New user added to the system.",
        "src_ip": "192.168.56.20",
        "user": "support",
    },
    "lab-550": {
        "alert_id": "lab-550",
        "hostname": "victime-ubuntu",
        "timestamp": "2026-11-11T21:14:02+0000",
        "severity": 7,
        "rule_id": "550",
        "rule_desc": "Integrity checksum changed.",
        "user": "root",
    },
}


def load_kb(path: Path) -> Any:
    from cybersoc.integration.knowledge import LexicalKnowledgeBase

    if not path.is_file():
        raise SystemExit(f"{path} est absent. Lance d'abord : python scripts/collect_kb.py")
    return LexicalKnowledgeBase(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alert", default="lab-5760", choices=sorted(ALERTS))
    parser.add_argument("--chunks", default=str(DEFAULT_CHUNKS))
    parser.add_argument("--top-k", type=int, default=3)
    parser.add_argument("--json", dest="json_path", default=str(DEFAULT_OUT))
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)

    from cybersoc.agents.workflow import build_mock_workflow

    kb = load_kb(Path(args.chunks))
    workflow = build_mock_workflow(retriever=kb)
    run = workflow.start(ALERTS[args.alert])
    state = run.state

    triage = state.get("triage") or {}
    evidence = [item for item in state.get("evidence") or [] if item.get("origin") == "vector"]
    risk = state.get("risk") or {}
    action = state.get("proposed_action") or {}

    print(f"alerte        : {args.alert}")
    print(
        f"triage        : {triage.get('category')} / {triage.get('severity')} "
        f"/ {triage.get('mitre')}"
    )
    print(f"statut        : {run.status}")
    print(f"passages cites: {len(evidence)} (affiches: {min(len(evidence), args.top_k)})")
    for item in evidence[: args.top_k]:
        title = str(item.get("title") or "")[:55]
        print(
            f"  [{item.get('ref')}] {title:<55} "
            f"{item.get('source_type'):<7} {item.get('score')}"
        )
    if risk:
        print(f"risque        : {risk.get('score')}/100 ({risk.get('level')})")
    if action:
        print(f"action        : {action.get('action_type')} -> {action.get('target')} "
              f"(approbation requise : {action.get('requires_approval')})")
    if run.pending:
        print("approbation   : en attente de decision humaine")

    if not args.no_save:
        payload = {
            "alert_id": args.alert,
            "status": run.status,
            "triage": triage,
            "knowledge": evidence,
            "risk": risk,
            "proposed_action": action,
            "pending": run.pending,
            "knowledge_backend": "bm25",
            "corpus": "data/processed/chunks.jsonl",
        }
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"resultat      : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""One alert, end to end: triage -> investigation -> cited passages.

The agents are Chayma's; the knowledge base is the week-2/3 corpus and the
retrieval layer is Maroua's. This script only wires them.

    python scripts/alert_rag_demo.py
    python scripts/alert_rag_demo.py --alert lab-5902 --top-k 5
    python scripts/alert_rag_demo.py --json results/week8_alert_rag_demo.json

Runs offline on purpose: the stub triage model and the mocked SOC tools remove
the GPU dependency, while the knowledge base is the *real* corpus
(``data/processed/chunks.jsonl``, 7 148 passages). Retrieval is BM25 here, so the
demo works before the embedding index is downloaded; the production path wraps
``VectorRAG`` behind the same protocol (``VectorKnowledgeBase``).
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

#: Three alerts of the Wazuh lab (wazuh/attack-log.md), used to show that the
#: knowledge base answers differently depending on what the alert is about.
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


def build_kb(path: Path, top_k: int) -> Any:
    from cybersoc.integration.knowledge import LexicalKnowledgeBase

    if not path.is_file():
        raise SystemExit(
            f"{path} est absent. Lance d'abord : python scripts/collect_kb.py"
        )
    return LexicalKnowledgeBase(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alert", default="lab-5760", choices=sorted(ALERTS))
    parser.add_argument("--chunks", default=str(DEFAULT_CHUNKS))
    parser.add_argument("--top-k", type=int, default=3)
    parser.add_argument("--json", dest="json_path", default=str(DEFAULT_OUT))
    parser.add_argument("--no-save", action="store_true")
    args = parser.parse_args(argv)

    from cybersoc.agents.mocks import StubTriageLLM
    from cybersoc.agents.tools import MockToolBox
    from cybersoc.integration.agents_kb import run_alert
    from cybersoc.llmops.tracing import Tracer

    kb = build_kb(Path(args.chunks), args.top_k)
    tracer = Tracer()
    result = run_alert(
        ALERTS[args.alert],
        kb=kb,
        llm=StubTriageLLM(),
        toolbox=MockToolBox(),
        tracer=tracer,
        top_k=args.top_k,
    )

    triage = result.triage or {}
    print(f"alerte        : {result.alert_id}")
    print(f"triage        : {triage.get('category')} / {triage.get('severity')} "
          f"/ {triage.get('mitre')}  (ok={result.triage_ok})")
    print(f"investigation : {result.stop_reason}, {result.iterations} itération(s)")
    print(f"passages KB   : {len(result.knowledge)}")
    for item in result.knowledge:
        title = item["title"][:60]
        print(f"  [{item['ref']}] {title:<60} {item['source_type']:<12} {item['score']}")

    print("preuves       :")
    for evidence in result.evidence:
        print(f"  - ({evidence['origin']}) {evidence['text'][:90]}")

    trace = tracer.to_dict()
    print(f"trace         : {trace['span_count']} spans, {trace['total_ms']} ms")
    for span in sorted(trace["spans"], key=lambda item: item["seq"]):
        print(f"  {'  ' * span['depth']}- {span['name']:<20} {span['duration_ms']:>7.2f} ms")

    if not args.no_save:
        payload = {
            **result.to_dict(),
            "knowledge_backend": "bm25",
            "corpus": str(Path(args.chunks).relative_to(PROJECT_ROOT).as_posix())
            if Path(args.chunks).is_relative_to(PROJECT_ROOT)
            else str(args.chunks),
            "trace": trace,
        }
        out = Path(args.json_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"résultat      : {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Week 2 — seed the cyber evaluation set that Fati will build on.

    python scripts/make_eval_seed.py --count 40

Produces ``results/week2_eval_seed.jsonl`` with two task families:

* ``retrieval``      — an analyst-style note taken from a knowledge-base document
                       (title and identifiers removed) with the expected source
                       id as ground truth.
* ``classification`` — the alerts recorded in ``wazuh/attack-log.md`` (Sakina's
                       week 1 simulation) with the severity label derived from the
                       Wazuh rule level and the MITRE technique as ground truth.

The retrieval excerpts are extracted mechanically, so they are a *seed*: Fati
owns the final wording and the scoring script (accuracy, F1, latency).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cybersoc.config import PROJECT_ROOT, get_settings  # noqa: E402
from cybersoc.rag.kb import RESULTS_DIR, load_documents  # noqa: E402

ATTACK_LOG = PROJECT_ROOT / "wazuh" / "attack-log.md"
SUMMARY_ROW = re.compile(r"^\|\s*(?P<date>[^|]+)\|\s*(?P<attack>[^|]+)\|\s*(?P<rule>\d+)\s*\|"
                         r"\s*(?P<level>\d+)\s*\|\s*(?P<technique>[^|]+)\|")

#: Wazuh severity convention used to derive the expected label.
SEVERITY_SCALE = [(0, 3, "low"), (4, 6, "medium"), (7, 9, "high"), (10, 15, "critical")]


def severity_from_level(level: int) -> str:
    for low, high, label in SEVERITY_SCALE:
        if low <= level <= high:
            return label
    return "unknown"


def _excerpt(document: dict[str, Any], max_chars: int = 260) -> str | None:
    """Name-free window of the document body, used as the analyst note.

    ATT&CK descriptions frequently repeat the technique name, so the window is
    built from the first sentences that do **not** contain it — otherwise the
    answer would be inside the question.
    """
    lines = [line for line in document["text"].split("\n") if line.strip()]
    if len(lines) < 2:
        return None
    body = re.sub(r"\s+", " ", " ".join(lines[1:])).strip()
    if len(body) < 80:
        return None

    name = str(document.get("name") or document.get("title") or "").lower()
    sentences = re.split(r"(?<=[.!?])\s+", body)

    window = ""
    for sentence in sentences:
        if name and name in sentence.lower():
            if window:
                break
            continue
        candidate = f"{window} {sentence}".strip()
        if len(candidate) > max_chars:
            if window:
                break
            window = sentence[:max_chars]
            break
        window = candidate

    window = window.strip()
    return window if len(window) >= 80 else None


def _spread(documents: list[dict[str, Any]], wanted: int) -> list[dict[str, Any]]:
    """Evenly spaced sample across a sorted list (deterministic, no RNG)."""
    if wanted <= 0 or not documents:
        return []
    step = max(1, len(documents) // wanted)
    return documents[::step][:wanted]


def build_retrieval_items(documents: list[dict[str, Any]], count: int) -> list[dict[str, Any]]:
    """Sample the three source types proportionally so no family dominates."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for document in documents:
        kind = document.get("source_type")
        if kind in {"mitre_attack", "cve", "cwe"}:
            groups.setdefault(kind, []).append(document)
    if not groups:
        return []

    ordered = {kind: sorted(items, key=lambda item: item["id"]) for kind, items in groups.items()}
    total = sum(len(items) for items in ordered.values())
    quota = {
        kind: max(1, round(count * len(items) / total)) for kind, items in ordered.items()
    }

    picked: list[dict[str, Any]] = []
    for kind, items in ordered.items():
        picked.extend(_spread(items, quota[kind]))
    picked.sort(key=lambda item: item["id"])

    # A group can under-deliver (excerpt impossible): top up from the leftovers.
    used = {document["id"] for document in picked}
    leftovers = [
        document
        for kind in ordered
        for document in ordered[kind]
        if document["id"] not in used
    ]
    queued = [*picked, *leftovers]

    items: list[dict[str, Any]] = []
    for document in queued:
        excerpt = _excerpt(document)
        if excerpt is None:
            continue
        items.append(
            {
                "id": f"eval-r{len(items) + 1:03d}",
                "task": "retrieval",
                "question": f"Identify the knowledge-base entry described here: {excerpt}",
                "expected_sources": [document["source_id"]],
                "source_type": document["source_type"],
                "document_id": document["id"],
            }
        )
        if len(items) >= count:
            break
    return items


def build_alert_items(path: Path = ATTACK_LOG) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    items: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = SUMMARY_ROW.match(line.strip())
        if not match:
            continue
        level = int(match.group("level"))
        technique = match.group("technique").strip()
        items.append(
            {
                "id": f"eval-a{len(items) + 1:03d}",
                "task": "classification",
                "input": {
                    "alert": match.group("attack").strip(),
                    "rule_id": match.group("rule"),
                    "date": match.group("date").strip(),
                },
                "expected": {
                    "severity": severity_from_level(level),
                    "wazuh_level": level,
                    "mitre_technique": technique,
                },
                "provenance": "wazuh/attack-log.md (simulation Sakina)",
            }
        )
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the evaluation seed set.")
    parser.add_argument("--count", type=int, default=40, help="number of retrieval items")
    args = parser.parse_args(argv)

    settings = get_settings()
    documents_path = settings.data_dir / "processed" / "documents.jsonl"
    if not documents_path.exists():
        parser.error(f"{documents_path} not found — run scripts/collect_kb.py first")

    documents = load_documents(documents_path)
    retrieval = build_retrieval_items(documents, args.count)
    alerts = build_alert_items()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    path = RESULTS_DIR / "week2_eval_seed.jsonl"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for item in [*retrieval, *alerts]:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    summary = {
        "retrieval_items": len(retrieval),
        "classification_items": len(alerts),
        "by_source_type": {
            kind: sum(1 for item in retrieval if item["source_type"] == kind)
            for kind in ("mitre_attack", "cve", "cwe")
        },
        "retrieval_method": "excerpt of the document body, title and identifiers removed",
        "classification_method": "Wazuh rule level mapped to low/medium/high/critical",
        "file": str(path.relative_to(PROJECT_ROOT)),
    }
    summary_path = RESULTS_DIR / "week2_eval_seed_summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

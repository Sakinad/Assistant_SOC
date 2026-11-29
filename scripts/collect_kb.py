"""Week 2 — collect, normalise and chunk the cybersecurity knowledge base.

    python scripts/collect_kb.py                     # ATT&CK + CWE + KEV
    python scripts/collect_kb.py --sources attack    # one source only
    python scripts/collect_kb.py --force             # re-download
    python scripts/collect_kb.py --limit 50          # quick smoke run

Outputs:

    data/raw/<source>/...            downloaded corpus (git-ignored)
    data/processed/documents.jsonl   normalised documents
    data/processed/chunks.jsonl      chunks ready for indexing
    results/week2_collection_stats.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cybersoc.rag.kb import SOURCES, collect, write_stats  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect and chunk the SOC knowledge base.")
    parser.add_argument(
        "--sources",
        default=",".join(SOURCES),
        help=f"comma-separated subset of {list(SOURCES)} (default: all)",
    )
    parser.add_argument("--limit", type=int, default=None, help="max documents per source")
    parser.add_argument("--force", action="store_true", help="re-download even if cached")
    parser.add_argument("--cti-dir", type=Path, default=None, help="folder of local CTI reports")
    parser.add_argument("--no-stats", action="store_true", help="do not write results/ JSON")
    args = parser.parse_args(argv)

    selected = [name.strip() for name in args.sources.split(",") if name.strip()]
    summary = collect(
        sources=selected,
        force=args.force,
        limit=args.limit,
        cti_dir=args.cti_dir,
    )

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if not args.no_stats:
        path = write_stats(summary)
        print(f"\nstats written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

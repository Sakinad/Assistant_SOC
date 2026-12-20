"""Verify the SHA-256 fingerprints of the downloaded corpora.

    python scripts/verify_corpus.py
    python scripts/verify_corpus.py --source attack

Exit code 1 when a file is altered or missing, so the check can gate a rebuild.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from cybersoc.rag.integrity import verify_manifest  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Vérifie les empreintes des corpus.")
    parser.add_argument("--raw", default=str(PROJECT_ROOT / "data" / "raw"))
    parser.add_argument("--source", default=None, help="attack, cwe, kev, cti")
    args = parser.parse_args()

    rows = verify_manifest(Path(args.raw), source=args.source)
    if not rows:
        print("aucune empreinte enregistrée — lancez d'abord scripts/collect_kb.py")
        return 1

    width = max(len(row["key"]) for row in rows)
    for row in rows:
        line = f"{row['key']:<{width}}  {row['status']}"
        if row["status"] == "altered":
            line += f"  attendu {row['expected'][:16]}… obtenu {row['actual'][:16]}…"
        print(line)

    bad = [row for row in rows if row["status"] != "ok"]
    print(f"\n{len(rows) - len(bad)}/{len(rows)} fichiers conformes")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())

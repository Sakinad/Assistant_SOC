"""Run the HTTP API locally.

    python scripts/serve_api.py                      # http://127.0.0.1:8000/docs
    python scripts/serve_api.py --port 8080
    python scripts/serve_api.py --vector             # Chroma instead of BM25
    $env:CYBERSOC_API_TOKEN="secret"; python scripts/serve_api.py

The service starts with the stub triage model and mocked SOC tools, so it runs
without GPU and without Wazuh. What is real is the corpus: 7 148 ATT&CK / CWE /
KEV passages behind ``/knowledge/search`` and behind every cited answer.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--vector", action="store_true", help="use the Chroma index")
    parser.add_argument("--chunks", default=None)
    args = parser.parse_args(argv)

    import uvicorn

    from cybersoc.api.app import create_app
    from cybersoc.api.service import build_default_service

    service = build_default_service(chunks_path=args.chunks, use_vector=args.vector)
    if not os.getenv("CYBERSOC_API_TOKEN"):
        print("ATTENTION : CYBERSOC_API_TOKEN n'est pas defini, l'API est ouverte.")
    print(f"retrieval : {service.knowledge_backend}")
    print(f"docs      : http://{args.host}:{args.port}/docs")
    uvicorn.run(create_app(service), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

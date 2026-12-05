"""Week 4 — ask one question to the Vector-RAG pipeline.

    python scripts/rag_demo.py "How is Kerberoasting detected?"
    python scripts/rag_demo.py --stub "anything"      # no model, checks wiring

Requires a built index (``python scripts/build_index.py``).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Vector-RAG demo")
    parser.add_argument("question", help="question in French or English")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--model", default=None, help="HF model id (default: .env)")
    parser.add_argument("--max-new-tokens", type=int, default=220)
    parser.add_argument("--stub", action="store_true", help="offline stub, no weights")
    parser.add_argument(
        "--dtype",
        default="float32",
        choices=["float32", "float16", "bfloat16"],
        help="model precision (float16 on GPU)",
    )
    parser.add_argument("--device", default="auto", help="cpu, cuda or auto (default: auto)")
    args = parser.parse_args()

    from cybersoc.config import get_settings
    from cybersoc.rag.embeddings import SentenceTransformerEmbedder
    from cybersoc.rag.pipeline import StubLLM, TransformersLLM, VectorRAG, resolve_device
    from cybersoc.rag.vectorstore import VectorStore

    settings = get_settings()
    embedder = SentenceTransformerEmbedder(
        settings.embedding_model,
        device=settings.embedding_device,
        batch_size=settings.embedding_batch_size,
        dimension=settings.embedding_dim,
    )
    store = VectorStore(
        path=settings.chroma_path,
        collection=settings.chroma_collection,
        embedder=embedder,
    )
    if store.count() == 0:
        print("Index empty: run `python scripts/build_index.py --rebuild` first.")
        return 1

    device = resolve_device(args.device)
    llm = (
        StubLLM()
        if args.stub
        else TransformersLLM(
            args.model or settings.slm_model_id, dtype=args.dtype, device=device
        )
    )
    print(f"device={device}")
    rag = VectorRAG(store, llm, embedder=embedder, top_k=args.top_k)
    result = rag.answer(args.question, max_new_tokens=args.max_new_tokens)

    print(f"\nQ: {result.question}")
    print(f"   status={result.status} model={result.model} {result.latency_ms:.0f} ms")
    print(f"\nA: {result.answer}\n")
    print("Sources:")
    for source in result.sources:
        mark = "*" if source.index in result.cited else " "
        print(
            f" {mark}[{source.index}] {source.source_id} — {source.title} "
            f"({source.source_type}, score {source.score})"
        )
    if result.invalid_citations:
        print(f"\nInvalid citations: {result.invalid_citations}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Application service behind the API.

The HTTP layer stays thin: it validates, authenticates and delegates. Everything
that touches the workflow lives here, so the same service can be driven by the
API, a script or a test without a web server.

Two rules that matter for a SOC:

* an approval decision must carry the alert id, the approver and a decision the
  workflow understands — the service refuses anything else before touching the
  graph;
* a thread id is opaque; asking for an unknown one answers ``None`` and the API
  turns that into a 404, never into a stack trace.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[3]


@dataclass
class SOCService:
    """Thin, testable wrapper around the agent workflow and the knowledge base."""

    workflow: Any
    retriever: Any
    knowledge_backend: str = "bm25"
    model: str = "stub"
    _alerts: dict[str, str] = field(default_factory=dict)

    # -- alerts ------------------------------------------------------------
    def start(self, alert: dict[str, Any]) -> dict[str, Any]:
        run = self.workflow.start(alert)
        self._alerts[run.thread_id] = str(alert.get("alert_id") or "")
        return self._present(run)

    def get(self, thread_id: str) -> dict[str, Any] | None:
        if thread_id not in self._alerts:
            return None
        return self._present(self.workflow.status(thread_id))

    def decide(
        self, thread_id: str, decision: dict[str, Any]
    ) -> dict[str, Any] | None:
        if thread_id not in self._alerts:
            return None
        payload = {
            "alert_id": self._alerts[thread_id],
            "decision": decision["decision"],
            "approver": decision["approver"],
            "comment": decision.get("comment"),
        }
        return self._present(self.workflow.resume(thread_id, payload))

    # -- knowledge ---------------------------------------------------------
    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        sources = self.retriever.retrieve(query, top_k=top_k)
        return [
            {
                "ref": source.source_id,
                "title": source.title,
                "source_type": source.source_type,
                "score": source.score,
                "chunk_id": source.chunk_id,
                "snippet": source.snippet,
            }
            for source in sources
        ]

    # -- presentation ------------------------------------------------------
    @staticmethod
    def _present(run: Any) -> dict[str, Any]:
        state = run.state or {}
        evidence = state.get("evidence") or []
        return {
            "thread_id": run.thread_id,
            "status": run.status,
            "alert_id": (state.get("alert") or {}).get("alert_id"),
            "triage": state.get("triage"),
            "risk": state.get("risk"),
            "proposed_action": state.get("proposed_action"),
            "pending": run.pending,
            "knowledge": [item for item in evidence if item.get("origin") == "vector"],
            "findings": state.get("findings") or [],
            "execution_result": state.get("execution_result"),
            "approval": state.get("approval"),
            "audit": state.get("audit") or [],
        }

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "knowledge_backend": self.knowledge_backend,
            "model": self.model,
            "alerts_tracked": len(self._alerts),
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }


def build_default_service(
    *,
    chunks_path: str | Path | None = None,
    use_vector: bool = False,
) -> SOCService:
    """Workflow on the real corpus, stub model and mocked SOC tools.

    ``use_vector=True`` swaps the BM25 retriever for ``VectorRAG``; it needs the
    embedding model and the Chroma index, and falls back with an explicit
    backend label rather than failing to start.
    """
    from cybersoc.agents.workflow import build_mock_workflow
    from cybersoc.integration.knowledge import LexicalKnowledgeBase

    path = (
        Path(chunks_path)
        if chunks_path
        else PROJECT_ROOT / "data" / "processed" / "chunks.jsonl"
    )
    if not path.is_file():
        raise RuntimeError(f"{path} is missing — run scripts/collect_kb.py first")

    backend = "bm25"
    retriever: Any = LexicalKnowledgeBase(path)

    if use_vector:
        try:
            from cybersoc.config import get_settings
            from cybersoc.integration.knowledge import VectorKnowledgeBase
            from cybersoc.rag.embeddings import SentenceTransformerEmbedder
            from cybersoc.rag.pipeline import StubLLM, VectorRAG
            from cybersoc.rag.vectorstore import VectorStore

            settings = get_settings()
            embedder = SentenceTransformerEmbedder(settings.embedding_model)
            store = VectorStore(
                path=settings.chroma_path,
                collection=settings.chroma_collection,
                embedder=embedder,
            )
            rag = VectorRAG(store=store, llm=StubLLM(), embedder=embedder)
            retriever = VectorKnowledgeBase(rag)
            backend = "chroma"
        except Exception:  # missing model, missing index: keep the offline path
            backend = "bm25"

    return SOCService(
        workflow=build_mock_workflow(retriever=retriever),
        retriever=retriever,
        knowledge_backend=backend,
    )

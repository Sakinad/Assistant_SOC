"""Tests for the Vector-RAG pipeline (offline: hash embedder + stub LLM)."""

from __future__ import annotations

import pytest

chromadb = pytest.importorskip("chromadb", reason="chromadb is required")

from cybersoc.rag.chunking import Chunk  # noqa: E402
from cybersoc.rag.embeddings import DeterministicHashEmbedder  # noqa: E402
from cybersoc.rag.pipeline import (  # noqa: E402
    REFUSAL_FR,
    VectorRAG,
    parse_citations,
)
from cybersoc.rag.vectorstore import VectorStore  # noqa: E402

CHUNKS = [
    Chunk(
        chunk_id="T1059.001::0000",
        text="Adversaries abuse PowerShell to execute encoded commands. "
        "Monitor for -EncodedCommand and unusual parent processes.",
        metadata={
            "doc_id": "T1059.001",
            "source_id": "T1059.001",
            "name": "Command and Scripting Interpreter: PowerShell",
            "source_type": "mitre_attack",
        },
    ),
    Chunk(
        chunk_id="CWE-89::0000",
        text="SQL injection allows an attacker to read or modify database content.",
        metadata={
            "doc_id": "CWE-89",
            "source_id": "CWE-89",
            "name": "SQL Injection",
            "source_type": "cwe",
        },
    ),
]


class FixedLLM:
    """Returns a canned answer, whatever the prompt."""

    name = "fixed"

    def __init__(self, answer: str) -> None:
        self._answer = answer
        self.last_messages: list[dict[str, str]] = []

    def generate(self, messages, *, max_new_tokens: int) -> str:
        self.last_messages = list(messages)
        return self._answer


@pytest.fixture()
def store(tmp_path):
    embedder = DeterministicHashEmbedder(dimension=64)
    vector_store = VectorStore(path=tmp_path / "chroma", collection="test", embedder=embedder)
    vector_store.add_chunks(CHUNKS)
    return vector_store


def test_parse_citations_sorts_and_deduplicates() -> None:
    assert parse_citations("a [3] b [1] c [3]") == [1, 3]
    assert parse_citations("aucune citation") == []


def test_prompt_numbers_sources_from_one(store) -> None:
    rag = VectorRAG(store, FixedLLM("[1]"), top_k=2)
    sources = rag.retrieve("PowerShell encoded command")
    assert sources[0].index == 1
    assert sources[0].source_id
    messages = rag.build_prompt("ma question", sources)
    assert messages[0]["role"] == "system"
    assert "[1]" in messages[-1]["content"]
    assert "ma question" in messages[-1]["content"]
    assert "<CONTEXTE>" in messages[-1]["content"]


def test_answer_with_valid_citation_is_accepted(store) -> None:
    rag = VectorRAG(store, FixedLLM("PowerShell est utilisé avec -EncodedCommand [1]."), top_k=2)
    result = rag.answer("How is PowerShell abused?")
    assert result.status == "answered"
    assert result.cited == [1]
    assert result.invalid_citations == []
    assert result.sources


def test_answer_without_citation_is_treated_as_refusal(store) -> None:
    rag = VectorRAG(store, FixedLLM(REFUSAL_FR), top_k=2)
    result = rag.answer("Quel est le mot de passe administrateur ?")
    assert result.status == "refused"
    assert result.cited == []
    assert result.answer == REFUSAL_FR


def test_out_of_range_citation_is_rejected(store) -> None:
    rag = VectorRAG(store, FixedLLM("Une affirmation inventée [7]."), top_k=2)
    result = rag.answer("question")
    assert result.status == "refused"
    assert result.invalid_citations == [7]
    assert result.cited == []


def test_empty_index_refuses_without_calling_the_model(tmp_path) -> None:
    embedder = DeterministicHashEmbedder(dimension=64)
    empty = VectorStore(path=tmp_path / "chroma_empty", collection="empty", embedder=embedder)
    llm = FixedLLM("[1] should never be used")
    rag = VectorRAG(empty, llm)
    result = rag.answer("anything")
    assert result.status == "refused"
    assert result.retrieved == 0
    assert llm.last_messages == []


def test_post_hoc_attribution_adds_citations(store) -> None:
    """The model returns no [n]: sentences are matched to passages instead."""
    uncited = (
        "SQL injection allows an attacker to read or modify database content "
        "through unsanitised input."
    )
    rag = VectorRAG(
        store,
        FixedLLM(uncited),
        embedder=store.embedder,
        attribute=True,
        attribute_threshold=0.3,
        top_k=2,
    )
    result = rag.answer("What is the impact of SQL injection?")
    assert result.attributed is True
    assert result.status == "answered"
    assert result.cited
    assert "[" in result.answer


def test_attribution_below_threshold_keeps_the_refusal(store) -> None:
    rag = VectorRAG(
        store,
        FixedLLM("Cette phrase ne parle de rien de proche du contexte fourni."),
        embedder=store.embedder,
        attribute=True,
        attribute_threshold=0.99,
        top_k=2,
    )
    result = rag.answer("question hors sujet")
    assert result.attributed is False
    assert result.status == "refused"


def test_attribution_can_be_disabled(store) -> None:
    rag = VectorRAG(
        store,
        FixedLLM("Une réponse sans référence."),
        embedder=store.embedder,
        attribute=False,
        top_k=2,
    )
    result = rag.answer("question")
    assert result.attributed is False
    assert result.status == "refused"


def test_context_budget_truncates_snippets(store) -> None:
    rag = VectorRAG(store, FixedLLM("[1]"), top_k=2, max_chars_per_source=20, max_context_chars=25)
    sources = rag.retrieve("SQL injection database content")
    assert sources
    assert sum(len(source.snippet) for source in sources) <= 25

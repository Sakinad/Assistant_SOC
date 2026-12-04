"""Tests for the Graph-RAG layer (offline: fake Neo4j driver)."""

from __future__ import annotations

import dataclasses

import pytest

chromadb = pytest.importorskip("chromadb", reason="chromadb is required")

from cybersoc.rag.chunking import Chunk  # noqa: E402
from cybersoc.rag.embeddings import DeterministicHashEmbedder  # noqa: E402
from cybersoc.rag.graph import GraphRetriever, HybridRAG  # noqa: E402
from cybersoc.rag.pipeline import Source, StubLLM, VectorRAG  # noqa: E402
from cybersoc.rag.vectorstore import VectorStore  # noqa: E402


class FakeSession:
    """Minimal stand-in for ``neo4j.Session`` returning canned rows."""

    def __init__(self, rows: dict[str, list[dict]]) -> None:
        self._rows = rows
        self.queries: list[str] = []

    def run(self, query: str, **parameters):
        self.queries.append(query)
        if "Vulnerability" in query:
            return self._rows.get("cve", [])
        if "Weakness {cwe_id" in query:
            return self._rows.get("cwe", [])
        if "Technique {attack_id" in query:
            return self._rows.get("technique", [])
        return []

    def __enter__(self) -> FakeSession:
        return self

    def __exit__(self, *args) -> None:
        return None


class FakeDriver:
    def __init__(self, rows: dict[str, list[dict]]) -> None:
        self.rows = rows
        self.session_obj = FakeSession(rows)

    def session(self) -> FakeSession:
        return self.session_obj


TECHNIQUE_ROWS = {
    "technique": [
        {
            "id": "T1059.001",
            "name": "Command and Scripting Interpreter: PowerShell",
            "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
            "tactics": ["Execution"],
            "subt": ["T1059.001 PowerShell"],
            "users": ["APT29"],
        }
    ]
}

CVE_ROWS = {
    "cve": [
        {
            "id": "CVE-2021-44228",
            "description": (
                "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP."
            ),
            "cvss": "10.0",
            "weaknesses": ["CWE-502 Deserialization of Untrusted Data"],
        }
    ]
}

CWE_ROWS = {
    "cwe": [
        {
            "id": "CWE-79",
            "name": "Improper Neutralization of Input During Web Page Generation",
            "description": "The product does not neutralize user-controllable input.",
        }
    ]
}


def test_extract_identifiers_normalises_and_deduplicates() -> None:
    found = GraphRetriever.extract_identifiers(
        "Compare t1059.001 with T1059.001, cve-2021-44228 and CWE-79 please"
    )
    assert found == {
        "technique": ["T1059.001"],
        "cve": ["CVE-2021-44228"],
        "cwe": ["CWE-79"],
    }


def test_no_identifier_means_no_graph_call() -> None:
    driver = FakeDriver(TECHNIQUE_ROWS)
    retriever = GraphRetriever(driver)
    assert retriever.retrieve("How do adversaries move laterally?") == []
    assert driver.session_obj.queries == []


def test_technique_lookup_builds_a_source() -> None:
    retriever = GraphRetriever(FakeDriver(TECHNIQUE_ROWS))
    sources = retriever.retrieve("What does T1059.001 do?")

    assert len(sources) == 1
    source = sources[0]
    assert source.index == 1
    assert source.source_id == "T1059.001"
    assert source.source_type == "kg_technique"
    assert source.score == 1.0
    assert "Execution" in source.snippet
    assert "APT29" in source.snippet


def test_cve_lookup_links_weaknesses() -> None:
    retriever = GraphRetriever(FakeDriver(CVE_ROWS))
    sources = retriever.retrieve("Is CVE-2021-44228 exploitable?")

    assert sources[0].source_id == "CVE-2021-44228"
    assert sources[0].source_type == "kg_vulnerability"
    assert "CWE-502" in sources[0].snippet


def test_cwe_lookup_returns_the_weakness() -> None:
    retriever = GraphRetriever(FakeDriver(CWE_ROWS))
    sources = retriever.retrieve("Explain CWE-79")

    assert sources[0].source_type == "kg_weakness"
    assert sources[0].title.startswith("Improper Neutralization")


def test_missing_node_returns_nothing() -> None:
    retriever = GraphRetriever(FakeDriver({}))
    assert retriever.retrieve("What is T9999?") == []


@pytest.fixture()
def vector_rag(tmp_path) -> VectorRAG:
    embedder = DeterministicHashEmbedder(dimension=64)
    store = VectorStore(path=tmp_path / "chroma", collection="kg_test", embedder=embedder)
    store.add_chunks(
        [
            Chunk(
                "doc1::0000",
                "RDP sessions used for lateral movement",
                {"source_id": "T1021.001"},
            ),
            Chunk(
                "doc2::0000",
                "PowerShell execution on Windows hosts",
                {"source_id": "T1059.001"},
            ),
        ]
    )
    return VectorRAG(store, StubLLM(), embedder=embedder, attribute=False, top_k=2)


def test_hybrid_puts_graph_hits_first_and_deduplicates(vector_rag) -> None:
    hybrid = HybridRAG(vector_rag, GraphRetriever(FakeDriver(TECHNIQUE_ROWS)), max_sources=5)
    sources = hybrid.retrieve("How is T1059.001 used?")

    assert sources[0].source_id == "T1059.001"
    assert sources[0].source_type == "kg_technique"
    ids = [source.source_id for source in sources]
    assert len(ids) == len(set(ids)), "duplicate source ids must be merged"
    assert [source.index for source in sources] == list(range(1, len(sources) + 1))


def test_hybrid_answer_reuses_the_cited_pipeline(vector_rag) -> None:
    hybrid = HybridRAG(vector_rag, GraphRetriever(FakeDriver(TECHNIQUE_ROWS)))
    result = hybrid.answer("What does T1059.001 do?")

    assert result.status == "answered"
    assert result.cited == [1]
    assert result.sources[0].source_type == "kg_technique"


def test_hybrid_falls_back_to_vectors_without_identifier(vector_rag) -> None:
    hybrid = HybridRAG(vector_rag, GraphRetriever(FakeDriver({})))
    sources = hybrid.retrieve("lateral movement over remote desktop")

    assert sources, "vector retrieval must still answer"
    assert all(source.source_type != "kg_technique" for source in sources)


def test_source_is_frozen() -> None:
    source = Source(1, "c1", "T1059", "PowerShell", "kg_technique", 1.0, "text")
    with pytest.raises(dataclasses.FrozenInstanceError):
        source.index = 2  # type: ignore[misc]

"""One place that assembles the SOC workflow from the environment (week 7).

Every module has a real implementation (owned by a teammate) and a mock (ours). This factory picks
the real one when it is configured and falls back to the mock **loudly**: each fallback is listed in
``info["warnings"]`` and shown by the API at ``/health``, so nobody mistakes a stub for the model.

    triage model   CYBERSOC_LLM_URL        -> HttpLLM (Fati's served model)   else StubTriageLLM
    retrieval      a retriever, or data/processed/chunks.jsonl (Maroua)       else MockRetriever
    graph          NEO4J_URI/USER/PASSWORD -> Neo4jGraphClient (Karima)       else MockGraphClient
    threat intel   always on (local KEV + ATT&CK files, empty when absent)
    execution      SandboxExecutor (simulation; nothing real is ever changed)
    approvers      CYBERSOC_APPROVERS=a,b  -> only these may approve or undo (optional)
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from cybersoc.agents.graph_clients import MockGraphClient, Neo4jGraphClient
from cybersoc.agents.llm_client import FailSafeLLM, http_llm_from_env
from cybersoc.agents.mocks import MockRetriever, StubTriageLLM
from cybersoc.agents.sandbox import SandboxExecutor
from cybersoc.agents.threat_intel import LocalThreatIntelClient, make_threat_intel_node
from cybersoc.agents.tools import MockToolBox
from cybersoc.agents.workflow import SOCWorkflow, allowlist, build_workflow

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CHUNKS = PROJECT_ROOT / "data" / "processed" / "chunks.jsonl"


@dataclass
class Assembly:
    workflow: SOCWorkflow
    info: dict[str, Any]
    llm: Any = None
    warnings: list[str] = field(default_factory=list)


PLACEHOLDER_SECRETS = frozenset({"", "change-me", "changeme", "password", "neo4j"})


def _load_dotenv() -> None:
    """Read ``.env`` into the process environment when python-dotenv is installed (never overrides)."""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    load_dotenv(PROJECT_ROOT / ".env", override=False)


def _approvers(env: Mapping[str, str]) -> Optional[Any]:
    names = [item.strip() for item in (env.get("CYBERSOC_APPROVERS") or "").split(",") if item.strip()]
    return allowlist(*names) if names else None


def build_soc_workflow(
    env: Optional[Mapping[str, str]] = None,
    *,
    retriever: Any = None,
    triage_llm: Any = None,
    chunks_path: Optional[Path] = None,
    executor: Any = "sandbox",
    with_threat_intel: bool = True,
) -> Assembly:
    if env is None:
        _load_dotenv()
        env = os.environ
    warnings: list[str] = []

    # -- triage model ------------------------------------------------------
    if triage_llm is None:
        http = http_llm_from_env(env)
        if http is None:
            triage_llm = StubTriageLLM()
            warnings.append("triage model is the keyword stub (CYBERSOC_LLM_URL not set)")
        else:
            triage_llm = FailSafeLLM(http)
    mode = "stub" if isinstance(triage_llm, StubTriageLLM) else "model"

    # -- retrieval ---------------------------------------------------------
    retrieval = "custom"
    if retriever is None:
        path = Path(chunks_path) if chunks_path else DEFAULT_CHUNKS
        if path.is_file():
            from cybersoc.integration.knowledge import LexicalKnowledgeBase

            retriever, retrieval = LexicalKnowledgeBase(path), "bm25"
        else:
            retriever, retrieval = MockRetriever(), "mock"
            warnings.append(f"retrieval is the 14-passage mock ({path.name} not found)")

    # -- knowledge graph ---------------------------------------------------
    graph: Any
    graph_name = "mock"
    uri, user, password = env.get("NEO4J_URI"), env.get("NEO4J_USER"), env.get("NEO4J_PASSWORD")
    if uri and user and password and password.strip().lower() in PLACEHOLDER_SECRETS:
        graph = MockGraphClient()
        warnings.append("graph is the mock (NEO4J_PASSWORD is still the .env.example placeholder)")
    elif uri and user and password:
        try:
            graph, graph_name = Neo4jGraphClient(uri, user, password), "neo4j"
        except Exception as exc:                       # driver missing or bad URI
            graph = MockGraphClient()
            warnings.append(f"Neo4j unavailable ({type(exc).__name__}): graph is the mock")
    else:
        graph = MockGraphClient()
        warnings.append("graph is the mock (NEO4J_URI/USER/PASSWORD not set)")

    extras: dict[str, Any] = {}
    if with_threat_intel:
        extras["threat_intel"] = make_threat_intel_node(LocalThreatIntelClient())

    sandbox = SandboxExecutor() if executor == "sandbox" else executor
    approvers = _approvers(env)
    workflow = build_workflow(
        triage_llm=triage_llm, toolbox=MockToolBox(), retriever=retriever, graph_client=graph,
        extra_evidence_nodes=extras, executor=sandbox, authorize=approvers,
    )
    info = {
        "mode": mode,
        "model": getattr(triage_llm, "name", "unknown"),
        "retrieval": retrieval,
        "graph": graph_name,
        "threat_intel": "local" if with_threat_intel else "off",
        "executor": "sandbox" if sandbox is not None else "dry-run",
        "approvers": "restricted" if approvers else "any authenticated user",
        "warnings": warnings,
    }
    return Assembly(workflow=workflow, info=info, llm=triage_llm, warnings=warnings)

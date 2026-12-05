"""Plumbing: give the SOC agents access to the knowledge base.

Nothing in ``cybersoc.agents`` is modified — the integration is a wrapper:

* :class:`KnowledgeToolBox` decorates any toolbox and adds a
  ``search_knowledge_base`` tool, which the investigation loop accepts because it
  validates tool names against ``toolbox.names()``;
* :class:`KnowledgePlanner` wraps the existing ``RulePlanner`` and asks the
  knowledge base once, before the log-level tools;
* :func:`run_alert` runs triage then investigation and returns one JSON-able
  result: classification, findings, the agent's evidence and the *cited passages*.

The distinction matters: the agent's ``Evidence`` entries explain *what it did*,
the ``knowledge`` list carries the citable sources (``Evidence.from_rag_source``)
that an analyst can check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cybersoc.agents.investigation import (
    Context,
    InvestigationOutcome,
    Planner,
    RulePlanner,
    Step,
    investigate,
)
from cybersoc.agents.schemas import Alert, Evidence
from cybersoc.agents.tools import MockToolBox, ToolResult
from cybersoc.agents.triage import TriageOutcome, run_triage
from cybersoc.llmops.tracing import Tracer
from cybersoc.rag.pipeline import Source

KB_TOOL = "search_knowledge_base"
KB_DESCRIPTION = (
    "Search the cyber knowledge base (MITRE ATT&CK, CWE, CISA KEV) and return "
    "numbered passages with their identifiers."
)


def build_query(ctx: Context) -> str:
    """Turn the alert (and the triage verdict) into a retrieval query.

    The technician wording of a Wazuh rule is a poor query on its own
    ("sshd: authentication failed"); adding the category and the technique id
    makes the search land on the right ATT&CK page.
    """
    triage = ctx.triage or {}
    parts: list[str] = []

    # The rule description carries the signal; the hostname, the IP and the rule
    # number are unique tokens that would dominate a lexical score without
    # meaning anything.
    description = (ctx.alert.rule_desc or "").strip().rstrip(".")
    if description:
        parts.append(description)

    category = str(triage.get("category") or "").strip()
    if category and category != "benign":
        parts.append(category.replace("_", " "))

    mitre = str(triage.get("mitre") or "").strip()
    if mitre and mitre.lower() != "none":
        parts.append(mitre)

    return " ".join(parts) if parts else ctx.alert.to_text()


class KnowledgeToolBox:
    """Decorator adding one read-only tool to an existing toolbox."""

    def __init__(
        self,
        inner: Any,
        kb: Any,
        *,
        top_k: int = 3,
        tracer: Tracer | None = None,
    ) -> None:
        self._inner = inner
        self.kb = kb
        self.top_k = top_k
        self._tracer = tracer or Tracer(enabled=False)
        self.sources: list[Source] = []

    @property
    def source(self) -> str:
        return getattr(self._inner, "source", "tool")

    def names(self) -> list[str]:
        return [*self._inner.names(), KB_TOOL]

    def describe(self) -> list[dict[str, Any]]:
        return [
            *self._inner.describe(),
            {"name": KB_TOOL, "description": KB_DESCRIPTION, "args": ["query", "top_k"]},
        ]

    def call(self, name: str, args: dict | None = None) -> ToolResult:
        if name != KB_TOOL:
            return self._inner.call(name, args)

        payload = args or {}
        query = str(payload.get("query") or "").strip()
        if not query:
            return ToolResult(False, "tool refused", error="empty query")
        try:
            top_k = int(payload.get("top_k") or self.top_k)
        except (TypeError, ValueError):
            top_k = self.top_k
        top_k = max(1, min(top_k, 10))

        with self._tracer.span("kb.search", query=query, top_k=top_k) as span:
            try:
                sources = self.kb.search(query, top_k)
            except Exception as exc:  # a broken KB must not break the investigation
                span["error"] = f"{type(exc).__name__}: {exc}"
                return ToolResult(
                    False,
                    "knowledge base unavailable",
                    error=f"{type(exc).__name__}: {exc}"[:200],
                )
            span["passages"] = len(sources)

        self.sources.extend(sources)
        if not sources:
            return ToolResult(
                True,
                "no passage found in the knowledge base",
                data={"sources": []},
                origin="vector",
            )

        head = "; ".join(f"{item.source_id} ({item.score:.2f})" for item in sources[:3])
        return ToolResult(
            True,
            f"{len(sources)} passage(s): {head}",
            data={"sources": [item.to_dict() for item in sources]},
            origin="vector",
        )


class KnowledgePlanner:
    """Ask the knowledge base first, then defer to the existing rule planner."""

    name = "kb-rule-planner"

    def __init__(self, inner: Planner | None = None) -> None:
        self.inner = inner or RulePlanner()

    def next_step(self, ctx: Context) -> Step:
        done = {tool for tool, _ in ctx.calls}
        if KB_TOOL not in done:
            return Step(KB_TOOL, {"query": build_query(ctx)})
        return self.inner.next_step(ctx)


@dataclass
class AlertRun:
    alert_id: str
    triage: dict[str, Any] | None
    findings: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    knowledge: list[dict[str, Any]] = field(default_factory=list)
    iterations: int = 0
    stop_reason: str = ""
    triage_ok: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "triage_ok": self.triage_ok,
            "triage": self.triage,
            "iterations": self.iterations,
            "stop_reason": self.stop_reason,
            "findings": self.findings,
            "evidence": self.evidence,
            "knowledge": self.knowledge,
        }


def run_alert(
    alert: Alert | dict,
    *,
    kb: Any,
    llm: Any,
    toolbox: Any | None = None,
    planner: Planner | None = None,
    tracer: Tracer | None = None,
    top_k: int = 3,
    #: The knowledge-base lookup adds one step to the four log-level tools, so
    #: the default bound is raised by one; the loop still refuses step 7.
    max_iterations: int = 6,
) -> AlertRun:
    """Triage then investigate one alert, with the knowledge base in the loop."""
    parsed = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
    tracer = tracer or Tracer(enabled=False)
    tools = KnowledgeToolBox(toolbox or MockToolBox(), kb, top_k=top_k, tracer=tracer)
    planner = planner or KnowledgePlanner()

    with tracer.span("alert.run", alert_id=parsed.alert_id) as run_span:
        model = getattr(llm, "name", "model")
        with tracer.span("agent.triage", alert_id=parsed.alert_id, model=model):
            triage: TriageOutcome = run_triage(parsed, llm)
            verdict = triage.result.model_dump() if triage.result else None

        outcome: InvestigationOutcome = investigate(
            parsed,
            verdict,
            tools,
            planner,
            max_iterations=max_iterations,
        )

        run_span["category"] = (verdict or {}).get("category", "unknown")
        run_span["knowledge_passages"] = len(tools.sources)

    return AlertRun(
        alert_id=parsed.alert_id,
        triage=verdict,
        triage_ok=verdict is not None,
        findings=outcome.findings,
        evidence=[item.model_dump() for item in outcome.evidence],
        knowledge=[Evidence.from_rag_source(source).model_dump() for source in tools.sources],
        iterations=outcome.iterations,
        stop_reason=outcome.stop_reason,
    )

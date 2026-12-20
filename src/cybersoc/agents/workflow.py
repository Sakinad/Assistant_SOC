"""Full SOC workflow: alert in, approved-or-rejected action, sandbox execution and audit trail out.

    triage -> (low risk: close) | investigation -> [rag, kg, extra sources] in parallel
           -> risk -> response -> approval (human, graph pauses) -> execute -> audit

* The graph **pauses** at ``approval`` (LangGraph ``interrupt``) until a human decision arrives.
  State is kept by a checkpointer, so ``start`` and ``resume`` can be separate API requests.
  The default ``MemorySaver`` lives in one process; use a persistent checkpointer for a real deployment.
* The thread id is the alert id, so the approval route can be ``/incidents/{alert_id}/approval``.
* ``execute`` re-validates the action (schema, then the policy for *this* alert and risk) and hands it to
  the executor. With ``SandboxExecutor`` the action is applied to a simulated environment; approval is what
  lifts ``dry_run``. Without an executor, nothing is applied (dry-run recorder).
* ``authorize(approver, action)`` can restrict who may approve or undo. The approver identity must come from
  the API's authentication, never from a free field.
* ``SOCWorkflow.undo`` reverts a reversible action and records it in the audit trail and the action log.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Optional

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import ValidationError

from cybersoc.agents.graph_clients import MockGraphClient
from cybersoc.agents.investigation import Planner, ToolBoxLike, make_investigation_node
from cybersoc.agents.kg_agent import GraphClient, make_kg_node
from cybersoc.agents.mocks import MockRetriever, StubTriageLLM
from cybersoc.agents.policy import check_action_policy
from cybersoc.agents.rag_agent import Retriever, make_rag_node
from cybersoc.agents.response import make_response_node
from cybersoc.agents.risk import make_risk_node
from cybersoc.agents.sandbox import SandboxExecutor
from cybersoc.agents.schemas import (
    DEFAULT_PROTECTED_TARGETS, AgentOutput, Alert, ApprovalDecision, ResponseAction,
)
from cybersoc.agents.state import SOCState
from cybersoc.agents.tools import MockToolBox
from cybersoc.agents.triage import LLM, make_triage_node, route_after_triage


# --------------------------------------------------------------------------
# Nodes added in week 5
# --------------------------------------------------------------------------
Authorizer = Callable[[str, dict], bool]


def allowlist(*approvers: str) -> Authorizer:
    """Authorizer that accepts only the named approvers."""
    allowed = frozenset(approvers)
    return lambda approver, action: approver in allowed


def _allowed(authorize: Optional[Authorizer], approver: str, action: Optional[dict]) -> bool:
    if authorize is None:
        return True
    try:
        return bool(authorize(approver, action or {}))
    except Exception:           # an authorizer that fails never grants access
        return False


def make_approval_node(executor: Any = None, authorize: Optional[Authorizer] = None):
    def approval_node(state: SOCState) -> dict:
        """Pause until a human decides. Anything unclear counts as a rejection (fail-safe)."""
        alert_id = (state.get("alert") or {}).get("alert_id")
        raw_action = state.get("proposed_action")
        preview: Optional[dict] = None
        try:
            action = ResponseAction.model_validate(raw_action)
            preview = (executor.describe(action) if executor is not None
                       else {"effect": "dry run only: nothing will be applied", "reversible": False,
                             "environment": "none"})
        except ValidationError:
            preview = None
        request = {
            "type": "approval_request",
            "alert_id": alert_id,
            "proposed_action": raw_action,
            "preview": preview,
            "risk": {k: (state.get("risk") or {}).get(k) for k in ("score", "level", "justification")},
        }
        answer = interrupt(request)       # the node restarts from here on resume: no side effect above
        decision: Optional[ApprovalDecision] = None
        problem: Optional[str] = None
        try:
            decision = ApprovalDecision.model_validate(answer)
            if decision.alert_id != alert_id:
                problem, decision = "approval is for a different alert", None
        except ValidationError as exc:
            problem = f"invalid approval payload: {exc.errors()[0]['msg']}"[:200]
        verdict = decision.decision if decision else "rejected"
        if decision and not _allowed(authorize, decision.approver, raw_action):
            problem, verdict = "approver not authorized", "rejected"
        audit = AgentOutput(
            agent_name="approval",
            input={"alert_id": alert_id, "proposed_action": raw_action},
            output={"decision": verdict, "approver": decision.approver if decision else None,
                    "comment": decision.comment if decision else None, "problem": problem},
        )
        return {"approval": verdict, "audit": [audit.model_dump()]}

    return approval_node


def make_execute_node(executor: Any = None, protected_targets: frozenset[str] = DEFAULT_PROTECTED_TARGETS):
    def execute_node(state: SOCState) -> dict:
        approval, raw = state.get("approval"), state.get("proposed_action")
        approver = next((a["output"].get("approver") for a in reversed(state.get("audit") or [])
                         if a.get("agent_name") == "approval"), None) or "unknown"
        result: dict[str, Any]
        if approval != "approved":
            result = {"status": "skipped", "executed": False, "reason": f"approval is {approval!r}"}
        else:
            action: Optional[ResponseAction] = None
            try:
                action = ResponseAction.model_validate(raw)        # second barrier before any execution
                violations = check_action_policy(action, state.get("alert") or {}, state.get("risk"), protected_targets)
            except ValidationError as exc:
                violations = [f"invalid action: {exc.errors()[0]['msg']}"[:200]]
            if violations or action is None:
                result = {"status": "refused", "executed": False, "reason": "; ".join(violations)}
            elif executor is None:
                result = {"status": "dry_run_recorded", "executed": False, "action": action.model_dump(),
                          "note": "no executor configured: nothing is applied"}
            else:
                try:   # approval is what lifts dry_run
                    record = executor.execute(action.model_copy(update={"dry_run": False}), actor=approver)
                    result = {"status": record.status, "executed": record.status == "applied",
                              "environment": record.environment, "record_id": record.record_id,
                              "reversible": record.reversible, "effect": record.effect,
                              "action": action.model_dump()}
                except Exception as exc:          # an executor failure must not break the workflow
                    result = {"status": "failed", "executed": False, "reason": f"{type(exc).__name__}: {exc}"[:200]}
        audit = AgentOutput(agent_name="execute", input={"approval": approval, "action": raw}, output=result)
        return {"execution_result": result, "audit": [audit.model_dump()]}

    return execute_node


def close_node(state: SOCState) -> dict:
    return {}


def audit_node(state: SOCState) -> dict:
    """Final summary entry: which path was taken and how it ended."""
    action = state.get("proposed_action")
    summary = AgentOutput(
        agent_name="audit",
        input={"alert_id": (state.get("alert") or {}).get("alert_id")},
        output={
            "path": "response" if action else "closed_after_triage",
            "triage": state.get("triage"),
            "risk": {k: (state.get("risk") or {}).get(k) for k in ("score", "level")} if state.get("risk") else None,
            "proposed_action": action,
            "approval": state.get("approval"),
            "execution": (state.get("execution_result") or {}).get("status"),
            "record_id": (state.get("execution_result") or {}).get("record_id"),
            "steps": len(state.get("audit") or []),
        },
    )
    return {"audit": [summary.model_dump()]}


# --------------------------------------------------------------------------
# Graph and runner
# --------------------------------------------------------------------------
@dataclass
class WorkflowRun:
    thread_id: str
    status: str                          # "awaiting_approval" | "completed"
    state: dict[str, Any]
    pending: Optional[dict[str, Any]]    # the approval request while paused


class SOCWorkflow:
    """Thin wrapper around the compiled graph: start, resume, status."""

    def __init__(self, app: Any, executor: Any = None, authorize: Optional[Authorizer] = None) -> None:
        self.app = app
        self.executor = executor
        self.authorize = authorize

    @staticmethod
    def _config(thread_id: str) -> dict:
        return {"configurable": {"thread_id": thread_id}}

    def status(self, thread_id: str) -> WorkflowRun:
        snapshot = self.app.get_state(self._config(thread_id))
        pending = next((i.value for task in snapshot.tasks for i in task.interrupts), None)
        return WorkflowRun(thread_id=thread_id, status="awaiting_approval" if pending else "completed",
                           state=dict(snapshot.values), pending=pending)

    def start(self, alert: dict, thread_id: Optional[str] = None) -> WorkflowRun:
        parsed = Alert.model_validate(alert)                  # a malformed alert fails here, loudly
        tid = thread_id or parsed.alert_id
        if self.app.get_state(self._config(tid)).values:
            raise ValueError(f"a workflow already exists for {tid!r}")
        self.app.invoke({"alert": parsed.model_dump()}, self._config(tid))
        return self.status(tid)

    def resume(self, thread_id: str, decision: Any) -> WorkflowRun:
        if self.status(thread_id).status != "awaiting_approval":
            raise ValueError(f"workflow {thread_id!r} is not waiting for an approval")
        payload = decision.model_dump() if isinstance(decision, ApprovalDecision) else decision
        self.app.invoke(Command(resume=payload), self._config(thread_id))
        return self.status(thread_id)


    def undo(self, thread_id: str, actor: str, reason: str = "") -> Any:
        """Revert the executed action of a finished workflow (sandbox actions that are reversible)."""
        if self.executor is None:
            raise ValueError("no executor configured")
        run = self.status(thread_id)
        result = run.state.get("execution_result") or {}
        record_id = result.get("record_id")
        if not record_id:
            raise ValueError(f"nothing to undo for {thread_id!r}")
        if not _allowed(self.authorize, actor, run.state.get("proposed_action")):
            raise PermissionError(f"{actor!r} is not authorized to undo this action")
        record = self.executor.undo(record_id, actor)       # raises UndoError when impossible
        entry = AgentOutput(agent_name="undo", input={"record_id": record_id, "actor": actor, "reason": reason[:200]},
                            output=record.to_dict())
        self.app.update_state(self._config(thread_id),
                              {"audit": [entry.model_dump()],
                               "execution_result": {**result, "undone": True, "undo_record_id": record.record_id}},
                              as_node="audit")
        return record


def build_workflow(
    *,
    triage_llm: LLM,
    toolbox: ToolBoxLike,
    retriever: Retriever,
    graph_client: GraphClient,
    planner: Optional[Planner] = None,
    checkpointer: Any = None,
    valid_mitre: Optional[frozenset[str]] = None,
    extra_evidence_nodes: Optional[dict[str, Any]] = None,
    protected_targets: frozenset[str] = DEFAULT_PROTECTED_TARGETS,
    executor: Any = None,
    authorize: Optional[Authorizer] = None,
) -> SOCWorkflow:
    """Assemble the graph. ``extra_evidence_nodes`` plugs more sources in parallel
    (for example the Threat Intelligence agent) as long as they write to ``evidence``."""
    extras = dict(extra_evidence_nodes or {})
    g = StateGraph(SOCState)
    g.add_node("triage", make_triage_node(triage_llm, valid_mitre=valid_mitre))
    g.add_node("investigation", make_investigation_node(toolbox, planner))
    g.add_node("rag", make_rag_node(retriever, valid_mitre=valid_mitre))
    g.add_node("kg", make_kg_node(graph_client))
    for name, node in extras.items():
        g.add_node(name, node)
    g.add_node("risk", make_risk_node())
    g.add_node("response", make_response_node(protected_targets))
    g.add_node("approval", make_approval_node(executor, authorize))
    g.add_node("execute", make_execute_node(executor, protected_targets))
    g.add_node("close", close_node)
    g.add_node("audit", audit_node)

    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", route_after_triage, {"close": "close", "investigate": "investigation"})
    branches = ["rag", "kg", *extras]
    for name in branches:
        g.add_edge("investigation", name)
    g.add_edge(branches, "risk")                  # waits for every branch
    g.add_edge("risk", "response")
    g.add_edge("response", "approval")
    g.add_edge("approval", "execute")
    g.add_edge("execute", "audit")
    g.add_edge("close", "audit")
    g.add_edge("audit", END)
    return SOCWorkflow(g.compile(checkpointer=checkpointer or MemorySaver()), executor, authorize)


def build_mock_workflow(**overrides: Any) -> SOCWorkflow:
    """Everything simulated: no GPU, no index, no Neo4j, and a sandbox executor. Used by the demo and the tests.
    Pass ``executor=None`` for the dry-run recorder."""
    params: dict[str, Any] = dict(triage_llm=StubTriageLLM(), toolbox=MockToolBox(),
                                  retriever=MockRetriever(), graph_client=MockGraphClient(),
                                  executor=SandboxExecutor())
    params.update(overrides)
    return build_workflow(**params)


def run_workflow(alert: dict, workflow: Optional[SOCWorkflow] = None) -> WorkflowRun:
    """Start the workflow for one alert (mocks by default). It stops at the approval request."""
    return (workflow or build_mock_workflow()).start(alert)

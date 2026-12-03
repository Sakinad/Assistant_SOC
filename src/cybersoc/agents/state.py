"""Shared state passed between all LangGraph nodes.

Fields annotated with ``operator.add`` are *accumulated* by LangGraph: two nodes
that both return ``{"evidence": [...]}`` extend the list instead of overwriting it.
"""

import operator
from typing import Annotated, Optional, TypedDict


class SOCState(TypedDict, total=False):
    alert: dict                                    # normalized alert (see schemas.Alert)
    triage: Optional[dict]                         # schemas.TriageResult as dict
    asset_criticality: Optional[str]               # low | medium | high | critical (KG Host.criticality)
    evidence: Annotated[list[dict], operator.add]  # schemas.Evidence items (RAG / KG / TI)
    findings: Annotated[list[str], operator.add]   # investigation findings
    risk: Optional[dict]                           # schemas.RiskAssessment as dict
    proposed_action: Optional[dict]                # schemas.ResponseAction as dict
    approval: Optional[str]                        # "approved" | "rejected" | None
    execution_result: Optional[dict]
    audit: Annotated[list[dict], operator.add]     # schemas.AgentOutput entries
    iterations: int                                # investigation loop counter (max 5)
    action_retries: int                            # response re-proposals after invalid action (max 2)

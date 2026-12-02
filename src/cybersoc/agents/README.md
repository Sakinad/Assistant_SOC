# cybersoc.agents

Workflow multi-agents LangGraph de l'assistant SOC (triage, investigation, réponse).

- `state.py` : état partagé `SOCState`
- `schemas.py` : contrats Pydantic (`Alert`, `TriageResult`, `Evidence`, `RiskAssessment`, `ResponseAction`, `AgentOutput`, `ApprovalDecision`)
- Conception : `docs/agents_workflow.md` ; formats : `docs/agents_interfaces.md`

Tests : `pytest tests/test_agents_schemas.py -v`

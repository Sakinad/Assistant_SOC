# cybersoc.agents

Workflow multi-agents LangGraph de l'assistant SOC (triage, investigation, réponse).

- `state.py` : état partagé `SOCState`
- `schemas.py` : contrats Pydantic (`Alert`, `TriageResult`, `Evidence`, `RiskAssessment`, `ResponseAction`, `AgentOutput`, `ApprovalDecision`)
- `triage.py` : agent de triage (prompt de Fati, analyse de la sortie, nœud LangGraph, règle de routage)
- `mocks.py` : outils et modèles simulés pour développer sans GPU ni Neo4j
- Conception : `docs/agents_workflow.md`, `docs/week2_agent_triage.md` ; formats : `docs/agents_interfaces.md`

Tests : `pytest tests/test_agents_schemas.py tests/test_agents_triage.py -v`
Démonstration : `python scripts/agents_triage_demo.py`

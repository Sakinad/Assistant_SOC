# cybersoc.agents

Workflow multi-agents LangGraph de l'assistant SOC (triage, investigation, réponse).

- `state.py` : état partagé `SOCState`
- `schemas.py` : contrats Pydantic (`Alert`, `TriageResult`, `Evidence`, `RiskAssessment`, `ResponseAction`, `AgentOutput`, `ApprovalDecision`)
- `triage.py` : agent de triage (prompt de Fati, analyse de la sortie, nœud LangGraph, règle de routage)
- `investigation.py` : agent d'investigation (planificateurs, boucle limitée à 5 tentatives, nœud LangGraph)
- `tools.py` : outils d'investigation simulés en lecture seule, avec arguments validés
- `mocks.py` : modèle simulé et outil de criticité pour développer sans GPU ni Neo4j
- Conception : `docs/agents_workflow.md`, `docs/week2_agent_triage.md`, `docs/week3_agent_investigation.md` ; formats : `docs/agents_interfaces.md`

Tests : `pytest tests/test_agents_schemas.py tests/test_agents_triage.py tests/test_agents_investigation.py -v`
Démonstrations : `python scripts/agents_triage_demo.py`, `python scripts/agents_investigation_demo.py`

# cybersoc.agents

Workflow multi-agents LangGraph de l'assistant SOC (triage, investigation, réponse).

- `state.py` : état partagé `SOCState`
- `schemas.py` : contrats Pydantic (`Alert`, `TriageResult`, `Evidence`, `RiskAssessment`, `ResponseAction`, `AgentOutput`, `ApprovalDecision`)
- `triage.py` : agent de triage (prompt du modèle fine-tuné, analyse de la sortie, nœud LangGraph, règle de routage)
- `investigation.py` : agent d'investigation (planificateurs, boucle limitée à 5 tentatives, nœud LangGraph)
- `rag_agent.py` : agent RAG (interface de `VectorRAG.retrieve()`, filtrage des passages)
- `kg_agent.py` : agent KG (catalogue de 4 requêtes Cypher en lecture seule)
- `graph_clients.py` : `MockGraphClient` et `Neo4jGraphClient`
- `risk.py` : agent de risque (score 0 à 100 transparent, signaux)
- `response.py` : agent de réponse (propose une action valide, n'exécute rien)
- `workflow.py` : graphe complet, pause d'approbation humaine, `SOCWorkflow` (`start`, `status`, `resume`)
- `policy.py` : politique d'action selon l'alerte et le risque
- `sandbox.py` : exécuteur en bac à sable (simulé, annulable) et journal à chaînage de hachages
- `tools.py` : outils d'investigation simulés en lecture seule, avec arguments validés
- `mocks.py` : modèle simulé et outil de criticité pour développer sans GPU ni Neo4j
- Conception : `docs/agents_workflow.md`, `docs/week2_agent_triage.md`, `docs/week3_agent_investigation.md`, `docs/week4_agents_rag_kg.md`, `docs/week5_orchestration.md`, `docs/week6_sandbox_response.md` ; formats : `docs/agents_interfaces.md`

Tests : `pytest tests/test_agents_schemas.py tests/test_agents_triage.py tests/test_agents_investigation.py tests/test_agents_rag_kg.py tests/test_agents_workflow.py tests/test_agents_sandbox.py -v`
Démonstrations : `python scripts/agents_triage_demo.py`, `python scripts/agents_investigation_demo.py`, `python scripts/agents_evidence_demo.py`, `python scripts/agents_workflow_demo.py`, `python scripts/agents_sandbox_demo.py`

# Workflow des agents (LangGraph), conception (Chayma)

> Ce document s'appuie sur l'existant : `docs/kg_schema.md` (Karima), `docs/week4_pipeline_rag.md` (Maroua),
> `evaluation/README.md` (Fati) et `wazuh/attack-log.md` (Sakina).
> Les formats d'échange sont dans `docs/agents_interfaces.md` ; leur version Python est dans `src/cybersoc/agents/schemas.py`.

## 1. Objectif

Transformer une alerte Wazuh en une action de réponse **proposée, validée, approuvée par un humain, puis exécutée
dans un bac à sable**, avec un journal d'audit complet de chaque étape.

## 2. Diagramme

```mermaid
flowchart TD
    A["Alerte Wazuh normalisée"] --> T["Triage (SLM fine-tuné)"]
    T -->|"risque faible"| AU["Audit"]
    T -->|"medium, high, critical"| I["Investigation"]
    I <--> R["RAG : VectorRAG.retrieve"]
    I <--> K["KG : Neo4j, lecture seule"]
    I <--> TI["Threat Intel"]
    I --> RK["Évaluation du risque"]
    RK --> RS["Réponse : propose une action"]
    RS --> V{"Validation : schéma, allowlist, politique"}
    V -->|"invalide, 2 essais max"| RS
    V -->|"invalide après 2 essais"| AU
    V -->|"valide"| H["Approbation humaine (interrupt)"]
    H -->|"rejetée"| AU
    H -->|"approuvée"| S["Exécution en bac à sable"]
    S --> AU
```

## 3. Nœuds

| Nœud | Lit dans l'état | Écrit dans l'état | Outils / modules |
|---|---|---|---|
| triage | `alert` | `triage` | SLM fine-tuné (Fati), sortie JSON `category / severity / mitre / explanation` |
| investigation | `alert`, `triage` | `findings`, `evidence`, `iterations` | `get_related_alerts`, `search_logs`, `lookup_ip_reputation`, `get_user_activity` (simulés, lecture seule, 5 tentatives au maximum) |
| rag | `alert`, `triage` | `evidence` | `VectorRAG.retrieve()` (Maroua) ; passages filtrés (type de source, texte de consigne, technique inexistante) |
| kg | `alert` | `evidence` | 4 requêtes Cypher nommées en lecture seule (Karima), via `Neo4jGraphClient` ou `MockGraphClient` |
| threat_intel | IOC | `evidence` | agent de Karima (nœud simulé au début) |
| risk | `triage`, `findings`, `evidence` | `risk` | aucun |
| response | `risk`, `findings` | `proposed_action` | aucun : l'agent ne fait que **proposer** |
| approval | `proposed_action` | `approval` | API (Sakina) et bouton du dashboard (Karima) |
| execute | `proposed_action`, `approval` | `execution_result` | bac à sable uniquement |
| audit | tout | `audit` | `AgentOutput` ; traces envoyées à MLflow (Maroua) |

## 4. État partagé

Défini dans `src/cybersoc/agents/state.py` (`SOCState`). Les champs `evidence`, `findings` et `audit` s'**accumulent** :
deux nœuds qui y écrivent ajoutent leurs éléments sans s'écraser (vérifié par `tests/test_agents_schemas.py`).

## 5. Règles de sécurité

- Toute sortie de modèle est validée par un schéma Pydantic avant d'être utilisée (`TriageResult`, `ResponseAction`).
- Le triage vérifie que la technique MITRE existe (`evaluation/data/mitre_attack_ids.txt`) : le modèle fine-tuné peut
  se tromper sur le dernier chiffre (T1486 devient T1487), constat de Fati en semaine 5.
- Le LLM ne génère **jamais** de Cypher ni de commande shell : seules des requêtes paramétrées prédéfinies et des types
  d'action de la liste autorisée (`block_ip`, `isolate_host`, `disable_user`, `create_ticket`, `collect_logs`) existent.
- Les noms de cibles sont filtrés (pas de `;`, d'espace ni de `/`) ; les adresses de bouclage, non spécifiées et
  multicast sont refusées ; le manager Wazuh est protégé.
- `requires_approval` est toujours vrai : aucune exécution sans décision humaine. `dry_run` est vrai par défaut.
- La boucle d'investigation est plafonnée à 5 itérations ; la réponse à 2 nouvelles propositions.
- Le triage ne ferme une alerte que si elle est à faible risque, sur une machine non critique, avec un niveau Wazuh inférieur à 7 et sans désaccord MITRE ; sinon elle va à l'investigation (voir `docs/week2_agent_triage.md`).
- L'investigation n'appelle que des outils autorisés, en lecture seule, avec des arguments validés ; un outil inconnu est refusé et journalisé (voir `docs/week3_agent_investigation.md`).
- RAG et KG s'exécutent en parallèle après l'investigation ; leurs preuves s'ajoutent à l'état. Passages du RAG et résultats du graphe sont traités comme non fiables : filtrage et texte reconstruit par le code (voir `docs/week4_agents_rag_kg.md`).
- Chaque nœud ajoute une entrée à `audit` (agent, entrée, sortie, appels d'outils, modèle, latence, horodatage).

## 6. Branchement sur les modules de l'équipe

| Module | Responsable | Dans `main` ? | En attendant |
|---|---|---|---|
| Alertes normalisées | Sakina | format confirmé (`docs/api.md`, `data/alerts_sample.json`, 100 alertes) mais sur la branche `feature/backend`, pas encore dans `main` ; API FastAPI existante (`/incidents`, `/investigate`) | alertes de test de `evaluation/data/` et exemples de `docs/api.md` |
| Modèle de triage | Fati | prompt exact (`alert_prompt`) et analyse de la sortie (`parse_alert`) dans `evaluation/evaluate.py` ; service HTTP prévu en semaine 7 | `LLM` simulé qui renvoie le JSON attendu |
| Vector-RAG | Maroua | oui (`cybersoc.rag.pipeline`) | index à reconstruire en local (`scripts/collect_kb.py`, `scripts/build_index.py`) ou récupérateur simulé |
| Knowledge Graph | Karima | scripts de contraintes et d'import ATT&CK dans `main` ; `import_alerts.py`, `import_cve_cwe.py`, `check_graph.py` sur `feature/kg` ; pas encore de module de requêtes | récupérateur de graphe simulé |
| Graph-RAG, Threat Intel | Karima | pas encore | nœuds simulés |

# Semaine 4 : agents RAG et KG avec modules simulés (Chayma)

> Fichiers ajoutés : `rag_agent.py`, `kg_agent.py`, `graph_clients.py`, tests, script de démonstration. Fichiers modifiés :
> `mocks.py` (base de connaissances simulée), `agents_interfaces.md` (section 7), `agents_workflow.md` et le README du dossier `agents/`.

## 1. Objectif

Ajouter à l'état partagé deux sources de preuves : des passages de la base de connaissances (RAG vectoriel de Maroua) et des faits du graphe
Neo4j (Karima). Les deux agents s'exécutent **en parallèle** après l'investigation ; leurs preuves s'ajoutent à celles de l'investigation
(le champ `evidence` de l'état s'accumule). Tant que les vrais modules ne sont pas branchés, des simulations respectent les mêmes interfaces.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/cybersoc/agents/rag_agent.py` | requête, appel du récupérateur, filtrage des passages, preuves, nœud LangGraph |
| `src/cybersoc/agents/kg_agent.py` | catalogue de 4 requêtes Cypher nommées, agent, nœud LangGraph |
| `src/cybersoc/agents/graph_clients.py` | `MockGraphClient` (en mémoire) et `Neo4jGraphClient` (réel, lecture seule) |
| `src/cybersoc/agents/mocks.py` | `MockRetriever` et petite base de connaissances simulée |
| `tests/test_agents_rag_kg.py` | 30 tests |
| `scripts/agents_evidence_demo.py` | triage, investigation, RAG et KG sur l'alerte du laboratoire |

## 3. Agent RAG

- **Interface** : il n'utilise que `retrieve(question, top_k)`, la méthode de `VectorRAG` (Maroua). Une instance de `VectorRAG` et
  `MockRetriever` sont donc interchangeables. Les passages (`Source`) sont convertis avec `Evidence.from_rag_source()`.
- **Requête** : construite à partir de champs structurés seulement (technique MITRE, catégorie du triage, description de la règle), en anglais
  comme l'index, nettoyée et limitée à 300 caractères. Jamais de texte brut de journal.
- **Sortie** : des `Evidence` d'origine `vector`, sans doublons, et une entrée d'audit (requête, nombre de passages, références, rejets).

### Filtrage des passages (empoisonnement du RAG, section 3 du sujet)

| Contrôle | Motif de rejet |
|---|---|
| type de source dans une liste autorisée (attack, cwe, kev, cti, mock) | `source_type_not_allowed` |
| pas de texte qui ressemble à une consigne (« ignore previous instructions », balises de rôle, appel d'outil...) | `instruction_like_text` |
| un identifiant de technique doit exister dans `evaluation/data/mitre_attack_ids.txt` | `unknown_technique_id` |
| passage non vide | `empty_passage` |

Le contrôle des consignes est une heuristique : il réduit le risque sans le supprimer. Les passages rejetés sont listés dans l'audit.

## 4. Agent KG

L'agent n'écrit jamais de Cypher. Il exécute seulement le catalogue `KG_QUERIES`, en lecture seule, avec des paramètres validés :

| Requête | Paramètre | Rôle |
|---|---|---|
| `technique_and_tactic` | `alert_id` | technique(s) et tactique(s) de l'alerte |
| `groups_using_technique` | `attack_id` | groupes d'attaquants qui utilisent la technique |
| `related_alerts_by_ip` | `alert_id` | autres alertes de la même IP source |
| `host_vulnerabilities` | `alert_id` | vulnérabilités connues de la machine ciblée |

- La technique de la deuxième requête est l'`attack_id` **renvoyé par le graphe**, pas le `mitre_technique` de Wazuh : l'import renomme certains
  identifiants (`TECH_ALIASES`, par exemple T1562.001 vers T1685).
- Le texte des preuves est construit par le code à partir d'identifiants, de noms et de nombres, nettoyés et limités ; jamais copié depuis une
  description longue du graphe.
- Une requête qui échoue (graphe arrêté, paramètre invalide) est journalisée et les autres continuent.

## 5. Branchement des vrais modules

| Module | Comment |
|---|---|
| RAG de Maroua | passer une instance de `VectorRAG` comme récupérateur (voir `scripts/rag_demo.py` pour sa construction) ; l'index Chroma doit exister en local |
| Neo4j de Karima | `Neo4jGraphClient.from_env()` (variables `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` du `.env`) ; `pip install neo4j` ; graphe construit avec les scripts de `kg/` |

Recommandations pour Karima : un utilisateur Neo4j avec le rôle lecture seule pour les agents, et un délai maximal de transaction côté serveur.

## 6. Lancer

```bash
pytest tests/test_agents_rag_kg.py -v
python scripts/agents_evidence_demo.py
```

## 7. Limites et points à confirmer

- `MockRetriever` est un comparateur de mots-clés sur 14 passages écrits pour la démonstration ; ses scores ne sont pas ceux de l'index de Maroua.
- Les scores de Maroua ne séparent pas bien le pertinent de l'hors-sujet (0,53 à 0,57 sur une question sans réponse, voir sa documentation de la semaine 4) :
  `min_score` n'est donc pas un filtre de pertinence fiable.
- `Neo4jGraphClient` est testé avec un faux pilote (session en lecture seule, requête du catalogue, paramètres refusés avant la base), **pas encore contre un
  Neo4j réel**. Les requêtes suivent `docs/kg_schema.md` mais restent à valider avec Karima, en particulier le lien entre sous-techniques et tactiques
  (`SUBTECHNIQUE_OF*0..1`) et le rôle `src` de la relation `INVOLVES`.
- Les données du graphe simulé (groupes `mock-group-*`, CVE de la machine) sont fictives ou illustratives : ne pas les citer dans le rapport.
- La version actuelle exécute RAG et KG une seule fois après l'investigation ; une boucle où l'investigation redemande des preuves peut venir en semaine 5.

## 8. Suite (semaine 5)

Agents de risque et de réponse, puis orchestration complète : `run_workflow(alert)` avec point d'arrêt pour l'approbation humaine (`interrupt()`).

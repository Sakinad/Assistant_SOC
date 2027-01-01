# CyberSOC AI — assistant SOC intelligent

Projet Master : assistant de Security Operations Center basé sur des SLM (Qwen, Phi),
un RAG hybride (vecteurs + Knowledge Graph) et des agents LangGraph.
## Équipe

- DAOUDI Sakina
- Fatima Zahra BOUKAB
- Jettioui Maroua
- AATAR Karima
- EL GHACHI Chayma

L'objectif n'est pas de « faire parler un modèle » mais de produire une réponse
**traçable** à partir d'une base de connaissances cyber : chaque affirmation est
rattachée à un passage cité, et une question hors base reçoit un refus explicite
plutôt qu'une invention.

```
Alerte Wazuh → normalisation → triage (catégorie, sévérité, ATT&CK)
             → investigation (RAG vectoriel + Knowledge Graph)
             → réponse citée + actions recommandées
```

## État des lieux

| Brique | État | Où |
|---|---|---|
| Base vectorielle et embeddings | Chroma + `bge-small-en-v1.5` (384 d, cosinus) | `src/cybersoc/rag/` |
| Corpus cyber | 4 575 documents → 7 148 chunks | `data/processed/` (non versionné) |
| Index vectoriel | 7 148 vecteurs, 48,2 Mo | `data/indexes/chroma/` |
| Vector-RAG cité | retrieval → prompt → génération → citations validées | `rag/pipeline.py` |
| Graph-RAG et Hybrid RAG | Neo4j + fusion, comparaison 4 configurations | `rag/graph.py` |
| LLMOps | prompts, datasets, modèles versionnés ; traces ; monitoring | `src/cybersoc/llmops/` |
| Agents | triage + investigation, outils mockés | `src/cybersoc/agents/` |
| Knowledge Graph | ATT&CK, CWE, CVE, relations | `kg/`, `docs/kg_schema.md` |
| Détection | Wazuh + 5 scénarios d'attaque documentés | `wazuh/attack-log.md` |
| Fine-tuning | LoRA / QLoRA sur Qwen2.5-3B, benchmark complet | `results/` |

## Démarrage rapide

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1            # Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
python scripts/check_env.py           # aller-retour embedder → Chroma → requête
pytest -q                             # 305 tests
python scripts/serve_api.py           # http://127.0.0.1:8000/docs
```

Python ≥ 3.11. Aucun service à lancer : Chroma est embarqué, le tracking MLflow
utilise SQLite. L'API expose le workflow (démarrage, décision, recherche) et
démarre sans GPU ; détail dans `docs/api_service.md`.

## RAG — décisions et résultats

### Les deux choix structurants (semaine 1)

| Décision | Choix | Raison courte |
|---|---|---|
| Base vectorielle | Chroma, `PersistentClient`, métrique cosinus | filtrage par métadonnées et CRUD natifs sans serveur ; Qdrant ne devient utile qu'au-delà de 10⁶ chunks |
| Embeddings | `BAAI/bge-small-en-v1.5`, 384 d | fenêtre 512 tokens ; `all-MiniLM-L6-v2` tronque à 256 et couperait silencieusement nos chunks de 800 caractères |

Justification complète : `docs/week1_rag_choix_techniques.md`.

### Corpus (semaine 2)

| Source | Documents | Chunks |
|---|---|---|
| MITRE ATT&CK (STIX) | 1 783 | 3 205 |
| MITRE CWE (XML) | 984 | 1 911 |
| CISA KEV (CVE exploitées) | 1 808 | 2 032 |
| **Total** | **4 575** | **7 148** |

Découpage 800 / 120 caractères, identifiants déterministes, métadonnées de
provenance (`source_type`, `source_id`, tactiques, CWE, éditeur).

### Index et recherche (semaine 3)

7 148 vecteurs construits en 1 171 s sur CPU (6,1 chunks/s). Sur 12 requêtes
bilingues : hit@5 = 0,75 en correspondance exacte, 0,917 en acceptant une
sous-technique, MRR 0,583, latence 30–50 ms.

### Vector-RAG cité (semaine 4)

Pipeline complet avec attribution des citations et garde-fou de refus :
5 réponses correctes sur 6 sondes, refus 2/2 sur les questions pièges,
citations valides 100 %.

Limite mesurée et documentée : Log4Shell remonte `CVE-2021-45046` au lieu de
`CVE-2021-44228` — deux CVE jumelles, question française sur corpus anglais.
C'est l'argument du retrieval hybride de la semaine 6.

### Comparaison des quatre configurations (semaines 5 et 6)

5 sondes notées, 1 question hors sujet, même modèle, même retrieval figé.

| Configuration | Exactitude | Refus | Latence moyenne |
|---|---|---|---|
| No-RAG (modèle seul) | 60 % | 1 | 8 140 ms |
| Vector-RAG | 40 % | 2 | 3 248 ms |
| Graph-RAG | 80 % | 1 | 1 424 ms |
| **Hybrid RAG** | **80 %** | **0** | 2 011 ms |

Lecture honnête : le No-RAG répond de mémoire et tombe juste sur des identifiants
célèbres, mais sans source exploitable. Le Vector-RAG échoue sur les questions
contenant un identifiant (`T1059.001`, `CVE-…`, `CWE-…`) parce que le corpus est
anglais ; le graphe les résout en un saut. L'hybride combine les deux et refuse
correctement la question hors sujet.

Détail et analyse des échecs : `docs/week5_graph_rag.md`.

## LLMOps — versionner, tracer, surveiller (semaine 7)

| Objet | Comment il est identifié |
|---|---|
| Prompts | `prompts/<nom>_v<n>.md` + front matter, empreinte SHA-256 journalisée ; chaque réponse porte `prompt_version` |
| Datasets | SHA-256, taille et nombre de lignes ; digest combiné du jeu d'évaluation et des snapshots |
| Modèles | identifiant + révision + format numérique + adaptateur (`Qwen/Qwen2.5-1.5B-Instruct@main[float16]`) |

Traces : spans imbriqués (retrieval, prompt, génération, validation, appels
d'outils), exportables en JSON ou en trace MLflow native. Sur une exécution
réelle des agents, 7 spans en 47 ms — le triage pèse 78 % du temps et un seul
outil 90 % de l'investigation.

Monitoring : garde-fous absolus (exactitude minimale, latence maximale, refus des
questions hors sujet) et détection de régression entre deux campagnes.

```bash
python scripts/llmops_snapshot.py         # prompts + datasets + modèles → manifeste + MLflow
python scripts/trace_agents.py            # trace locale (7 spans)
python scripts/monitor.py                 # rapport + code de sortie
mlflow ui --backend-store-uri sqlite:///mlruns/mlflow.db
```

Détail : `docs/week7_llmops.md`.

## Modèles et fine-tuning

Qwen2.5-3B-Instruct évalué sur GPU T4, décodage déterministe. Le fine-tuning LoRA
change la donne sur la technique MITRE, qui est le point faible du modèle de base.

| Configuration | Catégorie | Sévérité | Technique MITRE | Hallucination |
|---|---|---|---|---|
| Base FP16 | 92,5 % | 57,5 % | 22,5 % | 5,0 % |
| LoRA FP16 fusionné (1 époque) | 100 % | 80,0 % | 100 % | 0,0 % |
| QLoRA INT4 (3 époques) | 100 % | 82,5 % | 100 % | 0,0 % |

QLoRA tient dans 2,0 Go de VRAM contre 5,8 Go en FP16, au prix de la vitesse
(6,2 contre 18,3 tokens/s). Tableaux complets : `results/optimisation_summary.md`.

## Agents

Triage (catégorie, sévérité, technique ATT&CK) puis investigation multi-tours
avec outils (réputation IP, corrélation d'alertes, recherche de logs, activité
utilisateur). Les interfaces sont décrites dans `docs/agents_interfaces.md`, le
flux dans `docs/agents_workflow.md`. Les démonstrations tournent sans GPU :

```bash
python scripts/agents_triage_demo.py
python scripts/agents_investigation_demo.py
python scripts/agents_workflow_demo.py
python scripts/alert_rag_demo.py     # workflow complet sur le corpus réel
```

Le workflow attend un `retriever`. `cybersoc.integration` en fournit deux
derrière le même contrat `retrieve(question, top_k)` : `VectorKnowledgeBase`
(production) et `LexicalKnowledgeBase` (BM25 hors ligne sur les 7 148 passages).
Détail : `docs/integration_rag_agents.md`.

## Knowledge Graph (Neo4j)

Le KG relie les alertes Wazuh aux connaissances de cybersécurité (MITRE ATT&CK, CVE, CWE)
pour donner du contexte à l'assistant (Graph-RAG).

**Sources**

| Source | Contenu |
|---|---|
| MITRE ATT&CK (STIX) | 15 tactiques, 706 techniques, 747 malwares, 178 groupes d'intrusion |
| NVD (CVE/CWE) | 46 794 CVE, 975 CWE, 47 067 relations CAUSED_BY |
| Alertes Wazuh | 100 alertes, 1 hôte, 2 IP, 13 utilisateurs |

Le schéma complet (nœuds, relations, propriétés) est dans [`docs/kg_schema.md`](docs/kg_schema.md).

**Installation**

1. Installer Neo4j (Desktop ou Docker) et démarrer une base.
2. Créer un fichier `.env` à la racine (jamais commité) :

```
NEO4J_URI=bolt://127.0.0.1:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=<votre mot de passe>
```

3. Construire le graphe :

```
pip install -r requirements.txt
python kg/create_constraints.py
python kg/import_attack.py
python kg/import_cve_cwe.py
python kg/import_alerts.py
python kg/check_graph.py
```

**Client en lecture seule** (`src/cybersoc/kg/`)

- Toutes les requêtes sont paramétrées et exécutées en lecture seule (`execute_read`).
- **Le LLM ne génère jamais de Cypher** : le modèle appelle des fonctions fixes
  (`get_context_for_alert`, etc.), ce qui supprime le risque d'injection Cypher via le modèle.
- `format_context` produit des références `[K1]`, `[K2]`… utilisables comme preuves dans les réponses.

**Évaluation** : `python kg/eval_graph.py`

- 42 questions construites à partir de MITRE ATT&CK : **42/42 correctes**, latence médiane **27 ms**.
- Ce test mesure la **qualité de la récupération dans le graphe**, pas celle du LLM.

## Dashboard (React + TypeScript + Vite)

Fonctionnalités : liste des incidents, fenêtre de détail, graphe du Knowledge Graph
(zoom, légende), onglet **Explain with AI**, approbation ou rejet d'une action avec
confirmation, écran **Audit** des décisions.

![Incidents](docs/img/Incidents.png)
![Graphe](docs/img/Graph.png)
![Analyse IA](docs/img/AI.png)
![Audit](docs/img/Audit.png)

**Lancement**

```
cd frontend
npm install
npm run dev
npm run typecheck && npm test
```

Le dashboard est disponible sur http://localhost:5173. Il appelle l'API workflow
(port 8001) via le proxy Vite `/soc`.
Prérequis : `python scripts/collect_kb.py` puis `python scripts/serve_api.py --port 8001`.
La route du graphe (`graph_route.py`) est servie par l'API backend (port 8000).

**Authentification de l'approbateur** : selon le mode de l'API (`/health` → `approver_source`),
le dashboard envoie le nom de l'approbateur (modes open/token) ou le laisse déduire du
compte connecté (mode users).

## Limites connues (KG, dashboard, démonstration)

- L'approbation exécute les actions en **bac à sable** (aucune action réelle sur le système).
- Le classificateur de démonstration (mots-clés) produit encore des faux négatifs sur
  certaines alertes ; le modèle retenu pour la version finale est Qwen2.5-3B.
- La relation `HAS_VULNERABILITY` (machine → CVE) n'est pas encore alimentée.
- L'évaluation du KG mesure la récupération, pas la qualité des réponses du LLM.
## Détection et données

Wazuh (manager 192.168.56.10 + agent Ubuntu) avec 5 scénarios documentés :
brute-force SSH, création et suppression de compte, sudo, intégrité de fichiers.
Comparatif des jeux de données (OTRF retenu, CICIDS2017 en complément, Loghub
écarté) : `docs/datasets.md`.

## Structure du dépôt

```
src/cybersoc/
  config.py            configuration centralisée (pydantic-settings)
  rag/                 chunking, embeddings, Chroma, ingestion, pipeline, graphe
  llmops/              prompts, datasets, modèles, tracing, monitoring, tracking
  agents/              triage, investigation, outils, schémas
kg/                    schéma Neo4j et imports ATT&CK
prompts/               prompts versionnés
scripts/               collecte, index, démos, évaluations, LLMOps
tests/                 167 tests hors ligne
docs/                  une page par semaine + contrats et schémas
results/               résultats mesurés (JSON, Markdown)
data/                  corpus et index — jamais versionnés
```

## Tests et qualité

```bash
pytest -q                                   # 167 passed, 7 skipped
ruff check src tests scripts                # style
```

Les 7 tests ignorés dépendent du modèle réel ou du réseau ; tout le reste tourne
hors ligne, y compris les tests du pipeline (embedder déterministe) et des agents
(outils et modèle simulés).

## Reproduire l'évaluation

```bash
python scripts/collect_kb.py                # ATT&CK + CWE + KEV → data/processed
python scripts/build_index.py --rebuild     # 7 148 vecteurs (~20 min CPU)
python scripts/search_tests.py              # hit@k, MRR
python scripts/rag_demo.py "How do adversaries abuse PowerShell?"
python scripts/eval_generation.py           # 6 sondes, 4 métriques
python scripts/eval_four_configs.py         # No-RAG / Vector / Graph / Hybrid
python scripts/log_eval_mlflow.py           # enregistrement des runs
```

Les corpus et l'index ne sont pas versionnés : tout se reconstruit à partir des
sources officielles. Compter 60 Mo de téléchargement et 20 minutes d'indexation
sur CPU.

## Stockage et secrets

`data/` et `mlruns/` sont ignorés par Git. Le seul fichier de configuration
versionné est `.env.example` — aucun secret, aucun poids de modèle, aucun index
dans le dépôt.

## Équipe

| Module | Périmètre |
|---|---|
| RAG et LLMOps | RAG (vectoriel, graphe, hybride), LLMOps, README |
| Modèles | modèles, benchmark, fine-tuning, jeu de test |
| Agents | agents LangGraph (triage, investigation, risque, réponse, bac à sable) |
| Knowledge Graph | Knowledge Graph, dashboard |
| Backend et données | datasets, Wazuh, ingestion |

## Limites assumées

1. Le jeu d'évaluation compte 45 items : un seul item vaut 20 points d'exactitude
   sur les 5 sondes de la comparaison.
2. Le corpus CVE s'appuie sur le catalogue KEV (CVE réellement exploitées), pas
   sur l'intégralité de NVD.
3. Le connecteur CTI local est prêt mais aucun rapport n'est encore ingéré.
4. La révision des modèles Hugging Face reste `main` : à épingler sur un commit
   pour une reproductibilité stricte.
5. La génération sur CPU coûte ~85 s par réponse : les démonstrations passent par
   le GPU (Colab T4), le retrieval et les tests restent sur CPU.

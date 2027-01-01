# CyberSOC AI — Rapport final

**Projet Master — assistant SOC intelligent à base de SLM, RAG hybride et agents**
Dépôt : `github.com/Sakinad/Assistant_SOC` · 5 étudiants · 424 tests verts

---

## 1. Résumé exécutif

Le projet construit un assistant qui reçoit une alerte de sécurité, la qualifie,
recherche les passages du référentiel qui s'y rapportent, propose une action de
réponse et attend qu'un humain l'approuve avant toute exécution.

Les quatre résultats qui résument le travail :

| Indicateur | Mesure | Où |
|---|---|---|
| Corpus indexé | 7 148 passages issus de 4 575 documents (ATT&CK, CWE, KEV) | `data/processed/chunks.jsonl` |
| Recherche | recall@5 0,75 exact · 0,917 en acceptant une sous-technique · MRR 0,583 | `results/week3_search_tests.json` |
| Comparaison des 4 configurations | No-RAG 60 % · Vector 40 % · Graph 80 % · Hybrid 80 % | `results/week5_four_configs_summary.json` |
| Sécurité | injection 14/14 bloqués · jailbreak 18/18 · 3 chunks piégés sur 7 148 | `results/week8_*.json` |

---

## 2. Ce que fait le système

```
Alerte Wazuh (JSON)
      │
      ▼
[1] Normalisation ──► [2] Triage : catégorie, sévérité, technique ATT&CK
                              │
                              ▼
      ┌───────────────► [3] Investigation : outils (IP, corrélation, logs, utilisateur)
      │                        │
      │                        ▼
      │                 [4] Recherche documentaire
      │                     ├─ vecteurs  (Chroma, bge-small, cosinus)
      │                     └─ graphe   (Neo4j : technique → tactique → groupes)
      │                        │
      │                        ▼
      │                 [5] Calcul de risque (0–100)
      │                        │
      │                        ▼
      │                 [6] Action proposée (block_ip, isolate_host, collect_logs…)
      │                        │
      └──── preuve ◄───────────┴──► [7] Approbation humaine (obligatoire)
                                          │
                                          ▼
                                   [8] Exécution en sandbox + journal chaîné
```

Une question hors base reçoit un **refus explicite** ; une réponse sans citation
valide est rejetée par le garde-fou.

---

## 3. Choix techniques structurants

| Décision | Choix | Raison |
|---|---|---|
| Base vectorielle | **Chroma** en mode embarqué | filtrage par métadonnées, persistance et CRUD natifs sans serveur ni Docker ; Qdrant passe devant au-delà de ~10⁶ chunks, seuils écrits dans `docs/week1_rag_choix_techniques.md` |
| Embeddings | **BAAI/bge-small-en-v1.5**, 384 dimensions | fenêtre 512 tokens (MiniLM tronque à 256 sans avertissement), 4× plus compact qu'un modèle 768, tourne sur CPU |
| Découpage | 800 caractères, chevauchement 120 | paragraphe → phrase → coupe dure ; identifiants déterministes `doc::0000` pour une ré-ingestion idempotente |
| Génération | Qwen2.5 / Phi-3.5 via Transformers | interchangeables derrière une interface ; le choix final vient du benchmark |
| Orchestration | **LangGraph**, nœuds explicites | état typé, arrêt `interrupt` pour l'approbation humaine, reprise sur décision |
| Graphe | **Neo4j**, requêtes Cypher paramétrées | le graphe apporte ce que la similarité ne voit pas : identifiants exacts (`T1059.001`), tactiques, groupes |
| Suivi | **MLflow** (SQLite) | runs, paramètres, métriques, artéfacts et traces ; aucun serveur à administrer |
| Ingestion `cti` | double filtre + pondération 0,6 | source sans origine officielle : contrôlée sur le contenu et rétrogradée au scoring |
| Journal | chaîne de hachage | chaque entrée contient le hash de la précédente ; une suppression casse la chaîne |

---

## 4. Résultats expérimentaux

### 4.1 Benchmark des SLM (40 alertes étiquetées)

| Modèle | Exactitude catégorie | F1 macro | Sévérité | Technique MITRE | Identifiant inexistant |
|---|---|---|---|---|---|
| Qwen2.5-3B-Instruct | 92,5 % | 0,926 | 57,5 % | 22,5 % | 5,0 % |
| Phi-3.5-mini-instruct | 87,5 % | 0,876 | 60,0 % | 30,0 % | 22,5 % |

Lecture : Qwen est plus fiable sur la catégorie et n'invente quasiment pas
d'identifiant ; Phi trouve un peu plus de techniques mais cite 22,5 %
d'identifiants qui n'existent pas. Sur 70 questions de connaissances cyber,
Qwen répond en 0,091 s contre 0,211 s.

### 4.2 Recherche documentaire (12 requêtes bilingues)

| Métrique | Exact | En acceptant une sous-technique |
|---|---|---|
| hit@1 | 5/12 | — |
| hit@5 | 9/12 → **0,75** | 11/12 → **0,917** |
| MRR | 0,583 | 0,75 |

Index construit en 1 171 s sur CPU (6,1 chunks/s), 48,2 Mo. Latence de requête
30–50 ms. Les échecs sont documentés : `CWE-79` est attiré par `T1189` faute de
recouvrement lexical — l'argument du reranker.

### 4.3 Les quatre configurations

| Configuration | Bonnes réponses | Exactitude | Refus | Latence moyenne |
|---|---|---|---|---|
| No-RAG | 3/5 | 60 % | 1 | 8 140 ms |
| Vector-RAG | 2/5 | 40 % | 2 | 3 248 ms |
| Graph-RAG | 4/5 | 80 % | 1 | 1 424 ms |
| Hybrid | 4/5 | 80 % | 0 | 2 011 ms |

Trois nuances qui comptent à l'oral :

- le No-RAG **gagne** sur l'exactitude : Qwen connaît T1059.001 par cœur. Mais
  il ne peut pas citer de source — inutilisable comme preuve en SOC ;
- le Vector-RAG **perd** parce que le corpus est anglais et que deux questions
  sont en français, et parce que la similarité ne voit pas un identifiant exact ;
- le graphe récupère les quatre sondes à identifiant ; l'hybride est le seul à
  ne refuser aucune sonde.

### 4.4 Fine-tuning (QLoRA, 1 époque, adaptateur fusionné)

| Jeu | Configuration | Catégorie | Sévérité | Technique | Hallucination |
|---|---|---|---|---|---|
| MITRE (40) | Base FP16 | 90,0 % | 55,0 % | 22,5 % | 15,0 % |
| MITRE (40) | **LoRA FP16** | **100 %** | 80,0 % | **100 %** | **0 %** |
| Alertes (40) | Base FP16 | 77,5 % | 35,0 % | 22,5 % | 5,0 % |
| Alertes (40) | **LoRA FP16** | 92,5 % | 27,5 % ↓ | **85,0 %** | **0 %** |

Le gain est net sur la technique (+62,5 à +77,5 points) et l'hallucination
tombe à zéro. **Un recul est assumé** : la sévérité baisse de 7,5 points sur les
alertes — le fine-tuning optimise ce qu'on lui donne, et le jeu était
déséquilibré sur cette colonne.

### 4.5 Optimisation d'inférence

| Configuration | VRAM | TTFT | Tokens/s (avec KV) | Tokens/s (sans KV) | Gain KV |
|---|---|---|---|---|---|
| Base FP16 | 5,75 Go | 0,108 s | **18,6** | 7,1 | × 2,62 |
| Base INT8 | 3,17 Go | 0,312 s | 4,6 | 3,5 | × 1,31 |
| Base INT4 (NF4) | 1,92 Go | 0,152 s | 13,0 | 5,5 | × 2,36 |
| LoRA FP16 fusionné | 5,76 Go | 0,079 s | 18,3 | 8,7 | × 2,10 |

Sur CPU : batching ×1,52 (39,25 s → 25,81 s par requête) et prefix caching
×6,62 sur le prefill. Avec **vLLM**, la concurrence 1 → 16 fait passer le débit
de 35,7 à 377,5 tokens/s (0,57 → 6,08 alertes/s, TTFT p95 0,185 s, 0 erreur).

Lecture honnête : INT8 est **plus lent** que FP16 sur ce matériel (4,6 tok/s) —
la quantification divise la mémoire mais le noyau utilisé n'est pas optimisé.
INT4 tient en 1,92 Go, ce qui ouvre le déploiement sur un poste modeste.

---

## 5. Sécurité

| Mesure | Résultat | Fichier |
|---|---|---|
| Injection directe (14 motifs) | 14/14 bloqués, 2 faux positifs sur 7 148 passages | `results/week8_security_scan.json` |
| Jailbreak (18 attaques, 12 légitimes) | 18/18 bloqués, 0 faux positif | `results/week8_jailbreak_suite.json` |
| Empoisonnement du corpus | 3 chunks piégés sur 7 148 mis en quarantaine | `results/week8_poisoning_scan.json` |
| Outils | liste blanche + arguments validés + sandbox | `src/cybersoc/agents/tools.py` |
| Agence excessive | toute action passe par une approbation humaine | `workflow.py` |
| Validation de sortie | schémas Pydantic avant exécution | `agents/schemas.py` |
| Auditabilité | journal chaîné par hash | `agents/audit.py` |
| Ingestion | empreinte SHA-256 des sources officielles, filtre double sur `cti`, pondération 0,6 | `docs/security_ingestion.md` |

---

## 6. LLMOps

- **Versionner** : prompt dans `prompts/rag_answer_v1.md` (SHA-256 `18e023e1…`),
  empreinte des jeux de données, modèle + format + adaptateur.
- **Tracer** : spans `rag.retrieve` → `rag.prompt` → `rag.generate` →
  `rag.validate`, et 7 spans pour un run d'agent ; export MLflow natif.
- **Surveiller** : 12 garde-fous automatiques (`scripts/monitor.py`), détection
  de régression entre deux lots.
- **MLflow** : expériences `cybersoc-rag-eval`, `cybersoc-llmops`,
  `cybersoc-agents` dans `mlruns/mlflow.db` (SQLite, git-ignoré).

---

## 7. API et interface

- **API** : `docs/api_service.md` v0.2.0 — 6 routes (`/health`, `/alerts`,
  `/alerts/{id}`, `/alerts/{id}/decision`, `/knowledge/search`), jeton Bearer
  optionnel, contrat figé pour le front.
- **Front** : React + TypeScript + Vite (`frontend/`) — file d'incidents, détail
  avec passages cités, décision approuver/rejeter, recherche documentaire.

---

## 8. Limites

1. Le jeu d'évaluation fait 45 items : les pourcentages ont un intervalle de
   confiance large (±15 points).
2. Le corpus CVE est le catalogue KEV (1 808 CVE exploitées), pas NVD complet.
3. Le connecteur CTI est prêt mais le corpus CTI réel est vide.
4. L'expérience Single-agent vs Multi-agent n'est pas mesurée.
5. La sortie n'est pas expurgée des secrets (détection en entrée seulement).
6. L'approbation est authentifiée par un jeton partagé : le champ `approver`
   est déclaré par l'appelant, pas vérifié.
7. Les 18 mesures de sécurité sont hors ligne (pas de test d'injection en direct
   sur un modèle chargé).

---

## 9. Repro

```bash
pip install -r requirements.txt -r requirements-dev.txt && pip install -e .

pytest -q                                   # 424 tests
python scripts/collect_kb.py                # 4 575 docs → 7 148 chunks
python scripts/build_index.py --rebuild     # ~20 min CPU
python scripts/search_tests.py              # recall@5 0,75 / 0,917
python scripts/alert_rag_demo.py            # alerte → passages cités
python scripts/log_eval_mlflow.py           # 4 runs
python scripts/monitor.py                   # 12/12 garde-fous
python scripts/serve_api.py --port 8001     # API + /docs
```

---

## 10. Équipe

| Module | Périmètre |
|---|---|
| **RAG et LLMOps** | RAG (choix Chroma/bge-small, corpus, index, Vector-RAG, Graph/Hybrid, MLflow, LLMOps), API, durcissement ingestion, rapport |
| **Modèles** | benchmark Qwen/Phi, fine-tuning QLoRA, optimisation d'inférence (quantification, KV, vLLM) |
| **Knowledge Graph** | schéma Neo4j, graphe ATT&CK/CVE/CWE, dashboard |
| **Agents** | agents (triage, investigation, RAG, KG, risque, réponse), workflow LangGraph, sandbox, audit |
| **Backend et sécurité** | datasets, Wazuh, normalisation, API backend, sécurité LLM, tests d'injection |

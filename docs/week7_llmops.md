# Semaine 7 — LLMOps : versionner, tracer, surveiller (Maroua)

> Tâche du planning (S7, 9 – 15 déc) : « LLMOps : versioning des prompts,
> datasets et modèles ; traces des agents ; monitoring. »
>
> Ajouts : `prompts/rag_answer_v1.md`, `src/cybersoc/llmops/{prompts,datasets,models,tracing,monitoring}.py`,
> `scripts/{llmops_snapshot,trace_agents,monitor}.py`, 4 fichiers de tests,
> 3 artefacts de résultats. Deux modifications : `rag/pipeline.py` (prompt chargé
> depuis le registre, `prompt_version` dans chaque réponse, spans) et
> `src/cybersoc/llmops/__init__.py`. Aucun fichier des autres membres modifié.

## 1. Le problème, avant cette semaine

| Ce qui manquait | Conséquence concrète |
|---|---|
| Le prompt système était une constante Python dans `pipeline.py` | Modifier une phrase ne laissait aucune trace ; deux runs pouvaient différer sans qu'on sache pourquoi |
| Le jeu d'évaluation est un `.jsonl` modifiable | Une exactitude de 60 % ne voulait dire « 60 % sur quoi ? » |
| Un modèle est désigné par son nom Hub | `Qwen/Qwen2.5-1.5B-Instruct` est un dépôt mutable : les poids derrière peuvent changer |
| Aucune trace d'exécution | Impossible de dire si une réponse lente vient du retrieval, du modèle ou de la validation des citations |
| Aucun seuil | Une régression ne se voyait qu'en relisant les tableaux à la main |

## 2. Versioning — ce qu'un run peut désormais prouver

`scripts/llmops_snapshot.py` collecte trois identités et les écrit dans
`results/llmops_manifest.json` (versionné) et dans l'expérience MLflow
`cybersoc-llmops`.

### Prompts

| Prompt | Version | Empreinte | Emplacement |
|---|---|---|---|
| `rag_answer` | v1 | `18e023e1bc06e668` | `prompts/rag_answer_v1.md` |
| `triage_system` | `v2-explanation` | `1ece4c236952c259` | `src/cybersoc/agents/triage.py` (lecture seule) |

Le prompt du RAG vit maintenant dans un fichier avec front matter
(`name`, `version`, `description`) ; le nom de fichier et le front matter doivent
concorder, sinon le chargement échoue. Le corps est haché en SHA-256 : c'est
cette empreinte qui est journalisée, et elle change au moindre caractère.

Le prompt de triage appartient à Chayma : il n'a **pas** été déplacé, seulement
empreinté en lecture seule. La nomenclature est donc mixte pendant la transition,
et c'est assumé : on ne réécrit pas le travail d'un autre pour uniformiser.

Chaque réponse porte désormais `prompt_version` (`rag_answer@v1`) : une réponse
produite avec un ancien prompt est identifiable sans consulter les logs.

### Datasets

| Fichier | Lignes | Taille | SHA-256 |
|---|---|---|---|
| `results/week2_eval_seed.jsonl` | 45 | 18 180 o | `a030535ef5c6…` |
| `results/week5_retrieval_snapshot.json` | 690 | 51 697 o | `70d5a36b0fb4…` |
| `results/week5_four_configs_summary.json` | 54 | 1 122 o | `80289a6a7271…` |

Digest combiné : `8a8ecbef60f2e91b`. Les fichiers restent à leur place — le
manifeste porte leur identité, pas une copie. Un dataset absent est listé dans
`missing` au lieu d'être ignoré silencieusement.

### Modèles

| Rôle | Identité | Format |
|---|---|---|
| SLM | `Qwen/Qwen2.5-1.5B-Instruct@main[float16]` | float16, sans quantification, sans adaptateur |
| Embedder | `BAAI/bge-small-en-v1.5@main` | CPU |

Le format numérique fait partie de l'identité : le même modèle en `float16` et en
`nf4` ne donne ni la même qualité ni la même latence. Le champ `adapter` est
prévu pour le LoRA de Fati en S8.

## 3. Traces — où passe le temps

`Tracer` enregistre des spans nommés, imbriqués, avec durée et attributs. Deux
modes, un seul chemin de code : local (JSON) et MLflow (trace native).

Une exécution réelle des agents de Chayma, en local, sans GPU :

```
agent.run                     47.44 ms   alert lab-5760, stub-triage
├── agent.triage              36.89 ms   brute_force / medium / T1110
└── agent.investigation        9.25 ms   4 itérations, 4 appels d'outil
    ├── tool.call  get_related_alerts    0.06 ms  échec (alert_id inconnu)
    ├── tool.call  lookup_ip_reputation  0.13 ms  ok
    ├── tool.call  search_logs           0.07 ms  ok
    └── tool.call  get_user_activity     8.22 ms  ok — 90 % du temps d'investigation
```

Lecture utile : le triage coûte 78 % du temps total, et dans l'investigation
c'est un seul outil (`get_user_activity`, 17 alertes agrégées) qui domine. Sans
trace, on aurait conclu « l'agent est lent » ; avec la trace, on sait quoi
optimiser.

L'échec de `get_related_alerts` est conservé comme span en erreur, pas masqué :
c'est le comportement attendu avec les mocks, et cela prouve que l'agent continue
après un outil en échec (3 preuves sur 4 appels).

Export MLflow natif (`--mlflow`) : une trace à 7 spans, vérifiée dans
l'expérience `cybersoc-agents`. Coût mesuré de l'export : environ 600 ms pour
7 spans sur SQLite local — c'est un mode démonstration/audit, pas le mode
d'exécution courant.

## 4. Monitoring

`scripts/monitor.py` lit le store en lecture seule et applique deux contrôles
indépendants.

### Garde-fous absolus (dernier run de chaque configuration)

| Configuration | Exactitude | Refus | Latence | Run |
|---|---|---|---|---|
| graph | 80 % | 1 | 1 424 ms | `4f6c65a5` |
| hybrid | 80 % | 0 | 2 011 ms | `e2fb006d` |
| no_rag | 60 % | 1 | 8 140 ms | `7114f028` |
| vector | 40 % | 2 | 3 248 ms | `17ddb2cb` |

Trois contrôles par configuration — exactitude ≥ 40 %, latence ≤ 10 000 ms,
question hors sujet refusée — soit **12/12 qui passent**. Le plancher de 40 %
est volontairement bas : il attrape une panne (retrieval vide, garde-fou cassé),
pas une contre-performance.

### Régressions (batch courant vs batch précédent)

Le script regroupe les runs par préfixe de nom, prend les deux derniers batchs et
signale une baisse d'exactitude ≥ 10 points ou une hausse de latence ≥ 50 %.
Avec une seule campagne enregistrée, la section est vide : le mécanisme est
testé (4 tests) mais n'a rien à comparer. Il produira son premier verdict au
prochain run complet — c'est-à-dire en S8, quand le fine-tuning de Fati sera
comparé à la base.

Code de sortie 1 si un garde-fou échoue ou si une régression est détectée : le
script est utilisable tel quel dans une chaîne d'intégration.

## 5. Vérifications

- **167 tests passent**, 7 ignorés (dépendants du modèle ou du réseau) ; 41 des
  167 portent sur cette semaine.
- `ruff check` propre sur tous les fichiers ajoutés ou touchés. Les erreurs de
  lint restantes du dépôt sont dans les fichiers des autres membres.
- Les trois scripts ont été exécutés pour de vrai, pas seulement testés :
  manifeste écrit, runs MLflow créés, trace exportée, rapport de monitoring
  généré.

## 6. Reproduire

```bash
python scripts/llmops_snapshot.py     # prompt + datasets + modèles -> manifeste + MLflow
python scripts/trace_agents.py        # trace locale (7 spans) -> results/week7_agent_traces.json
python scripts/trace_agents.py --mlflow   # + trace native dans cybersoc-agents
python scripts/monitor.py             # rapport + code de sortie
mlflow ui --backend-store-uri sqlite:///mlruns/mlflow.db
```

## 7. Limites assumées

1. **La révision du modèle reste `main`.** Le champ existe et est journalisé, mais
   aucun commit Hub n'est épinglé : sans réseau au moment du run, on ne peut pas
   le résoudre. À figer en S8 quand les poids fine-tunés seront publiés.
2. **45 items d'évaluation.** Les garde-fous héritent de cette faible granularité :
   un seul item vaut 20 points d'exactitude sur 5 sondes.
3. **Pas de dérive de données.** On surveille les métriques du run, pas la
   distribution des questions entrantes. Un SOC réel en aurait besoin ; ce n'est
   pas au programme de la semaine.
4. **Un seul batch.** La détection de régression est écrite et testée, mais n'a
   pas encore produit de verdict réel.

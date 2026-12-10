# Semaine 5 — Évaluer No-RAG vs Vector-RAG et brancher le suivi MLflow (Maroua)

> Tâche du planning (S5, 25 nov – 1 déc) : « Évaluer No-RAG vs Vector-RAG ;
> installer MLflow ou Langfuse pour le suivi. »
>
> Fichiers ajoutés : `src/cybersoc/llmops/tracking.py`,
> `scripts/log_eval_mlflow.py`, `tests/test_llmops_tracking.py`, ce document et
> `results/week5_mlflow_runs.json`. Aucun fichier des autres membres modifié.

## 1. Ce qui est comparé

Deux configurations, **le même modèle, les mêmes questions, le même décodage**.
Seul le contexte change — c'est la condition pour que l'écart mesure le RAG et
non le modèle.

| Configuration | Contexte fourni au modèle | Garde-fou |
|---|---|---|
| `no_rag` | aucun : le modèle répond de mémoire | consigne « si tu n'es pas sûr, réponds *Je ne sais pas* » |
| `vector` | top-5 Chroma (7 148 vecteurs, `bge-small-en-v1.5`) | contexte vide ou citation invalide → refus |

Modèle : `Qwen/Qwen2.5-1.5B-Instruct`, `float16`, Colab T4.
Sondes : 5 questions notées (4 avec identifiant attendu, 1 sémantique) + 1 sonde
hors sujet pour mesurer le refus. Retrieval figé le 2026-12-04
(`results/week5_retrieval_snapshot.json`).

Critère de notation, identique pour les deux : **la réponse contient-elle
l'identifiant attendu ?** (`T1059.001`, `CWE-89`, `CWE-79`, la CVE du graphe).
Une sous-technique compte pour sa technique parente. Le score ne dépend donc pas
de la formulation du modèle.

## 2. Résultats mesurés

| Configuration | Bonnes réponses | Exactitude | Refus | Erreurs | Latence moyenne |
|---|---|---|---|---|---|
| No-RAG | 3 / 5 | **60 %** | 1 | 1 | 8 140 ms |
| Vector-RAG | 2 / 5 | **40 %** | 2 | 1 | 3 248 ms |

Sonde hors sujet (« recette du couscous royal ») : **refusée dans les deux
configurations**, avec la phrase exacte du garde-fou côté Vector-RAG
(« Je ne sais pas d'après la base de connaissances. »).

## 3. Lecture honnête de ces chiffres

**Le No-RAG gagne de 20 points, et ce n'est pas une bonne nouvelle pour lui.**
Qwen2.5-1.5B restitue de mémoire les identifiants les plus célèbres du domaine
(techniques ATT&CK connues, CWE classiques). Une réponse exacte sans source
n'est pas exploitable dans un SOC : l'analyste ne peut ni la vérifier ni la
rattacher à un correctif. Et le modèle ne peut pas connaître une CVE publiée
après son entraînement — c'est exactement ce que teste la sonde CVE construite
depuis le graphe.

**Le Vector-RAG tombe à 40 %, en dessous du No-RAG, et la cause est le
retrieval, pas la génération.** Les 2 refus ne sont pas des erreurs du modèle :
le bon passage n'arrive pas dans le top-5, le prompt interdit d'inventer, donc
le système refuse. Le garde-fou fonctionne ; c'est la recherche en amont qui
manque. Hypothèse principale, cohérente avec les sondes : plusieurs questions
sont posées en français sur un corpus et un embedding anglais
(`bge-small-en-v1.5`), et un identifiant (`CVE-…`, `CWE-…`) n'a pas de
traduction — un embedding ne sait pas distinguer deux identifiants, il ne voit
que du sens.

**Trois enseignements pour la suite du projet :**

1. L'exactitude seule est une mauvaise métrique de pilotage. Il faut lire
   **exactitude + refus + provenance**. Une configuration qui répond juste sans
   citer n'a pas la même valeur qu'une configuration qui cite.
2. Le Vector-RAG n'est pas « mauvais » : il est **incomplet sur les requêtes à
   identifiant**. C'est précisément l'argument qui justifie le Hybrid RAG de la
   semaine 6 (lookup par clé dans le KG, puis fusion avec le vectoriel).
3. Un échantillon de 5 sondes vaut 20 points par question. L'écart est net et
   cohérent avec la théorie, mais il ne doit pas être présenté comme une mesure
   de performance générale.

## 4. Suivi MLflow

MLflow est déjà déclaré dans `requirements.txt` (`mlflow>=2.16,<4`).
`Settings.mlflow_tracking_uri` pointe sur une base SQLite dans `mlruns/` :

```
sqlite:///<racine du dépôt>/mlruns/mlflow.db
```

Le backend fichier (`file:./mlruns`) a été abandonné : MLflow 3.x le place en
maintenance et refuse de démarrer sans variable d'échappement. SQLite est le
backend recommandé, il reste local, sans serveur ni compte.

```bash
pip install "mlflow>=2.16,<4"
python scripts/log_eval_mlflow.py
mlflow ui --backend-store-uri sqlite:///mlruns/mlflow.db   # http://127.0.0.1:5000
```

### Ce qui est enregistré

Un **run par configuration** dans l'expérience `cybersoc-rag-eval` :

| Type | Contenu |
|---|---|
| Paramètres | `model`, `device`, `top_k`, `retrieval_snapshot`, `config` |
| Métriques | `hits`, `scored_probes`, `accuracy`, `accuracy_pct`, `refusals`, `avg_latency_ms`, `refused_off_topic` |
| Étiquettes | `week=S5`, `stage=evaluation`, `config=<no_rag\|vector\|graph\|hybrid>` |
| Artefact | le résumé JSON de l'évaluation, attaché au run |

Les paramètres partagés sont **identiques dans les quatre runs** : c'est ce qui
rend la comparaison défendable. Un test le vérifie explicitement
(`tests/test_llmops_tracking.py::test_shared_params_are_identical_across_runs`).

Les identifiants de run sont écrits dans `results/week5_mlflow_runs.json` — ce
fichier est versionné, contrairement à `mlruns/` (git-ignoré) qui contient la
base SQLite et les artefacts.

### Pourquoi MLflow et pas Langfuse

Le planning laisse le choix. MLflow est retenu pour trois raisons : il tourne
**en local sans serveur ni compte**, il versionne paramètres, métriques et
artefacts dans le même dépôt de suivi, et il couvre déjà le jalon S7 (versioning
des prompts, datasets et modèles, traces des agents). Langfuse reste pertinent
pour l'observabilité des traces LLM en production ; il sera réévalué en S7 si le
besoin de tracing temps réel se confirme.

## 5. Limites assumées

- Cinq sondes notées seulement : suffisant pour trancher entre deux
  configurations sur un point précis, insuffisant pour une conclusion générale.
- L'évaluation porte sur un retrieval **figé** au 2026-12-04 : si le corpus ou
  l'index change, il faut régénérer l'instantané avant de comparer.
- Le modèle est `Qwen2.5-1.5B-Instruct`, pas le modèle final du projet : le
  choix définitif vient du benchmark de Fati. Le classement No-RAG / Vector-RAG
  ne dépend pas de cette taille, mais les valeurs absolues, si.
- Le magasin MLflow local (`mlruns/`) n'est pas partagé : un coéquipier qui veut
  rejouer les runs lance le script, il ne récupère pas les nôtres.

## 6. Reproduire

```bash
python scripts/export_retrieval_snapshot.py     # fige le retrieval
python scripts/log_eval_mlflow.py               # enregistre les runs MLflow
python -m pytest -q tests/test_llmops_tracking.py
```

Le résumé source reste `results/week5_four_configs_summary.json` ; la comparaison
des quatre configurations (dont Graph et Hybrid) est documentée dans
`docs/week5_graph_rag.md`.

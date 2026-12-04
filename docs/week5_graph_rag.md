# Semaine 5 — Graph-RAG : le Knowledge Graph au service du RAG (Maroua)

> Fichiers ajoutés : `src/cybersoc/rag/graph.py`, `scripts/graph_demo.py`,
> `tests/test_graph.py`, ce document et les résultats. Le KG lui-même reste le
> travail de Karima : je consomme son schéma (`docs/kg_schema.md`) sans le modifier.

## 1. Objectif

La semaine 4 a mesuré une faiblesse précise : sur « Log4Shell », la recherche
vectorielle remonte **CVE-2021-45046** au lieu de **CVE-2021-44228**, parce que
deux CVE jumelles ont des descriptions presque identiques. Un embedding ne sait
pas distinguer deux identifiants, il ne voit que du sens.

La semaine 5 ajoute la structure manquante : quand la question contient un
identifiant, on ne cherche plus « un passage qui ressemble », on **interroge le
graphe par clé**.

## 2. Décision d'architecture : qui fait quoi

| Question | Répond | Pourquoi |
|---|---|---|
| « Comment se déplacer latéralement ? » | Vectoriel | paraphrase, pas d'identifiant à interroger |
| « Que fait T1059.001 ? » | Graphe | clé exacte + voisinage (tactique, sous-techniques, acteurs) |
| « CVE-2021-44228 ? » | Graphe | lookup exact, insensible à la formulation |
| Question en français sur une base anglaise | Graphe si identifiant | un identifiant est indépendant de la langue |

Conséquence technique : le graphe ne remplace pas le vectoriel, il le **complète**.

## 3. Implémentation

`GraphRetriever`
- extrait les identifiants de la question par expression régulière :
  `T\d{4}(\.\d{3})?`, `CVE-\d{4}-\d{4,}`, `CWE-\d{1,4}` ;
- exécute des requêtes Cypher **paramétrées** (aucune concaténation de chaîne,
  donc aucune injection Cypher possible) ;
- convertit chaque résultat en objet `Source` — **le même type que la recherche
  vectorielle**, avec `score = 1.0` (un match par identifiant n'est pas une
  similarité approximative).

`HybridRAG`
- concatène les sources graphe puis vectorielles ;
- déduplique par `source_id` et garde le texte le plus long ;
- renumérote les `[n]` et tronque à `max_sources`.

`VectorRAG.answer_from_sources()`
- extrait du pipeline de la semaine 4 : la génération, la validation des
  citations et le garde-fou de refus sont **partagés**, pas dupliqués.

## 4. Ce que le graphe apporte en plus

Pour une technique, la requête renvoie en un seul saut : tactique(s), nom,
description, sous-techniques et acteurs qui l'utilisent. Ce sont des relations
qui, dans le corpus vectoriel, sont dispersées sur plusieurs chunks — voire
absentes.

## 5. Tests

`tests/test_graph.py` — 10 tests hors ligne (driver Neo4j simulé) :
extraction et normalisation des identifiants, absence d'appel quand la question
n'en contient pas, construction des `Source` pour technique / CVE / CWE, lien
CVE → CWE, fusion et déduplication hybride, repli sur le vectoriel, réutilisation
du pipeline cité, immuabilité de `Source`.

## 6. Reproduire

```bash
python kg/create_constraints.py
python kg/import_attack.py
python scripts/graph_demo.py                 # comparaison des rangs
python scripts/graph_demo.py --answer        # + réponses citées
```

Variables attendues : `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, et un index
Chroma déjà construit (`scripts/build_index.py --rebuild`).

## 7. Résultats mesurés

Graphe chargé : 706 techniques, 15 tactiques, 747 malwares, 178 groupes,
975 faiblesses, 50 549 vulnérabilités, 67 339 relations.
Index vectoriel : 7 148 vecteurs, `BAAI/bge-small-en-v1.5`.

### 7.1 Retrieval : vectoriel seul vs hybride (top-k = 5)

| Sonde | Question | Vectoriel | Hybride |
|---|---|---|---|
| g01 | T1059.001 — tactique et groupes | absent du top 5 | **rang 1** (graphe) |
| g02 | conséquences de CWE-89 | absent du top 5 | **rang 1** (graphe) |
| g03 | déplacement latéral par RDP (aucun identifiant) | rang 3 | rang 3 (vectoriel) |
| g04 | impact de CWE-79 | absent du top 5 | **rang 1** (graphe) |
| g05 | CVE-2026-15431 | absent du top 5 | **rang 1** (graphe) |

`hit@5` : vectoriel **1/5**, hybride **5/5**. Top-1 : 0 → 4. Quatre sondes sur
cinq sont récupérées par le graphe, la cinquième reste au vectoriel comme prévu.

## 8. Accélérer l'évaluation avec un GPU (Colab)

Vingt-quatre générations sur CPU prennent une vingtaine de minutes, pour un
résultat qui ne dépend pas du matériel. La parade : **séparer le retrieval de la
génération**.

| Étape | Où | Durée |
|---|---|---|
| Retrieval (Chroma 7 148 vecteurs + Neo4j) | local, figé une fois | quelques secondes |
| Génération (Qwen2.5-1.5B-Instruct) | Colab T4, `float16` | ~2 minutes |

```bash
python scripts/export_retrieval_snapshot.py   # -> results/week5_retrieval_snapshot.json
```

Puis `notebooks/week5_four_configs_colab.ipynb` rejoue les quatre configurations
sur ces passages figés. Le prompt, la validation des citations et le garde-fou de
refus viennent du paquet `cybersoc` réel — ce n'est pas une réimplémentation.

**Limite assumée** : l'instantané fige l'index et le graphe à une date. Si le
corpus ou le KG change, il faut le régénérer, sinon la mesure porte sur l'ancien
état.

## 9. Limites assumées

- Le graphe n'intervient que sur identifiant explicite. Une question du type
  « la faille du serveur de facturation » ne donne rien côté graphe.
- Les nœuds `Vulnerability` et `Weakness` dépendent de l'import de Karima
  (`kg/import_cve_cwe.py`, encore sur sa branche). Sans lui, seules les
  techniques sont résolues.
- L'extraction est purement lexicale : pas de reconnaissance d'entité nommée,
  donc pas de résolution des alias (« Log4Shell » sans identifiant).

# Semaine 3 — indexation vectorielle et tests de recherche (Maroua)

> Fichiers ajoutés uniquement. L'index reste hors Git (`data/indexes/` est ignoré) :
> il se reconstruit avec `python scripts/build_index.py --rebuild`.

## 1. Indexation

| Paramètre | Valeur |
|---|---|
| Base vectorielle | Chroma persistante (`soc_kb`), métrique cosinus |
| Embeddings | `BAAI/bge-small-en-v1.5`, 384 dimensions, normalisés L2 |
| Chunks indexés | **7 148** |
| Batch | 32 |
| Matériel | CPU uniquement |
| Durée de construction | **1 171 s** (~19,5 min), soit **6,1 chunks/s** |
| Emplacement | `data/indexes/chroma` |

Commande : `python scripts/build_index.py --rebuild` → `results/week3_index_stats.json`.

Le débit de 6,1 chunks/s sur CPU s'explique par la taille du corpus et l'absence de GPU ;
l'index est construit une fois puis rechargé instantanément (persistance validée en S1). Une
indexation complète sur Colab GPU ramènerait ce temps à quelques minutes.

## 2. Tests de recherche

12 requêtes (10 en anglais, 2 en français) avec source attendue connue.
`python scripts/search_tests.py` → `results/week3_search_tests.json`.

| Métrique | Valeur |
|---|---|
| hit@1 (identifiant exact) | 5 / 12 |
| hit@5 (identifiant exact) | 9 / 12 — **recall@5 = 0,75** |
| MRR (exact) | 0,583 |
| hit@5 en acceptant une sous-technique | **11 / 12 — recall@5 = 0,917** |
| MRR (sous-technique acceptée) | 0,75 |
| Latence par requête | 30–50 ms (hors chargement du modèle) |

Deux métriques sont reportées parce que le scoring exact est trop strict pour ATT&CK :
une requête qui vise `T1110` (Brute Force) et reçoit `T1110.001` (Password Guessing) obtient
une réponse **correcte** du point de vue de l'analyste.

### Détail des requêtes

| # | Langue | Requête (résumé) | Attendu | Rang exact | Rang famille |
|---|---|---|---|---:|---:|
| q01 | en | PowerShell + commande encodée après un document Word | T1059.001 | 2 | 2 |
| q02 | en | échecs SSH répétés depuis une IP | T1110 | — | 1 |
| q03 | en | session RDP vers un autre poste | T1021.001 | 2 | 2 |
| q04 | en | pièce jointe malveillante en accès initial | T1566.001 | 2 | 2 |
| q05 | en | dump des identifiants depuis la mémoire LSASS | T1003.001 | **1** | 1 |
| q06 | en | Kerberoasting | T1558.003 | **1** | 1 |
| q07 | en | Log4j JNDI RCE | CVE-2021-44228 | **1** | 1 |
| q08 | en | mot de passe en dur dans le code | CWE-798 | 2 | 2 |
| q09 | en | injection SQL | CWE-89 | **1** | 1 |
| q10 | en | script injecté dans une page web | CWE-79 | — | — |
| q11 | fr | PowerShell encodé après pièce jointe | T1059.001 | **1** | 1 |
| q12 | fr | déplacement latéral en bureau à distance | T1021.001 | — | 1 |

## 3. Analyse des échecs

- **q10 (CWE-79)** : la formulation « script injecté dans une page web » attire `T1189`
  (Drive-by Compromise). Les descriptions CWE sont courtes et abstraites, donc moins bien
  captées par un embedding généraliste. C'est un argument mesuré en faveur du **reranking**
  et du **Hybrid RAG lexical (BM25)** prévu en S6.
- **q02 / q12** : la bonne réponse est une sous-technique ; l'échec n'est qu'un artefact du
  scoring exact (cf. métrique famille).
- **q01 / q03 / q04 / q08** : bonne réponse en rang 2, systématiquement derrière une entrée
  voisine plus générique. Un `top_k` de 5 reste suffisant pour le LLM.

## 4. Ce que la semaine 4 doit reprendre

1. Recall@k et MRR sur le **jeu d'évaluation de 40 items** (S2) au lieu de 12 requêtes choisies
   à la main : mesure plus robuste.
2. Comparaison **No-RAG vs Vector-RAG** avec les mêmes requêtes et le même index.
3. Le pipeline de génération branché sur `VectorStore.query` (déjà le point d'entrée unique).

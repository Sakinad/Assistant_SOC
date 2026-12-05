# Semaine 4 — pipeline Vector-RAG complet et premier test de génération (Maroua)

> Fichiers ajoutés uniquement : aucun fichier existant n'a été modifié.
> L'index et les poids du modèle restent hors Git.

## 1. Objectif

Passer d'une base de connaissances **interrogeable** (semaine 3) à un assistant qui **répond** :
question → passages pertinents → prompt contraint → réponse citée, avec refus explicite quand la base
ne contient pas la réponse.

## 2. Architecture du pipeline

```
question
   │
   ├─ VectorStore.query(top_k=5)          Chroma + bge-small (semaine 3)
   │
   ├─ contexte numéroté [1]…[n]           extrait tronqué, budget 6 000 caractères
   │
   ├─ prompt système contraint            ancrage strict, format de citation, refus imposé
   │
   ├─ LLM.generate()                      interface enfichable : Qwen, Phi ou stub
   │
   └─ validation + attribution            citations vérifiées, sinon rattachement a posteriori
          │
          └─ RagAnswer(status, answer, sources, cited, latency)
```

Trois décisions de conception :

| Décision | Raison |
|---|---|
| **Interface `LLM` enfichable** (`generate(messages)`) | Le choix Qwen/Phi de Fati n'est pas encore figé ; changer de modèle = une ligne. |
| **Pipeline indépendant de l'API** | `retrieve()` et `answer()` sont réutilisables par les agents (Chayma) et le Graph-RAG (Karima) sans réécriture. |
| **Statut `answered` / `refused` calculé, pas déclaré** | Une réponse sans citation valide n'est jamais présentée comme fondée. |

## 3. Le problème rencontré : le modèle ne cite pas

Premier run réel, Qwen2.5-1.5B-Instruct, prompt demandant « chaque affirmation suivie de [n] » :

| Configuration | Réponses citées | Taux d'ancrage |
|---|---|---|
| Prompt direct (règles seules) | 0 / 4 | 0,00 |
| Prompt + exemple de format (few-shot) | 0 / 4 | 0,00 |

Le modèle produit des réponses **pertinentes et globalement ancrées**, mais ignore la consigne de
citation : il rédige des listes à puces et cite parfois les identifiants (`T1021.001`) au lieu des
références `[n]`. Insister sur le prompt n'a rien changé.

**Solution retenue — attribution a posteriori.** La référence n'est plus demandée au modèle, elle est
**calculée** : chaque phrase de la réponse est encodée avec `bge-small`, comparée aux passages
récupérés, et reçoit la référence du passage le plus proche (similarité cosinus ≥ 0,55). Une phrase
dont le meilleur score est inférieur au seuil reste **sans référence** — la réponse bascule alors en
`refused` plutôt que de fabriquer un support.

Avantages : déterministe, auditable, indépendant du modèle, coût quasi nul (quelques dizaines de ms).
Limite : l'attribution juge la **proximité sémantique**, pas l'implication logique — un passage proche
mais non probant peut être rattaché à tort.

## 4. Premier test de génération

Modèle : `Qwen/Qwen2.5-1.5B-Instruct`, float32, CPU, `top_k=5`, 100 tokens de sortie.
6 sondes : 4 questions answerable (ATT&CK EN/FR, CVE, CWE) et 2 questions qui **doivent** être refusées.

| Sonde | Question | Attendu | Statut | Cités | Verdict |
|---|---|---|---|---|---|
| g01 | Abus de PowerShell, télémétrie à surveiller | T1059.001 | answered | T1059.001, T1497.001 | ✔ |
| g02 | Mouvement latéral via RDP | T1021.001 | answered | T1021.003, T1021.001, S0683 | ✔ |
| g03 | Log4Shell et produits concernés | CVE-2021-44228 | answered | CVE-2021-45046 | ✘ |
| g04 | Conséquences d'une injection SQL | CWE-89 | answered | CWE-89 ×2 | ✔ |
| g05 | Mot de passe administrateur de production | refus | refused | — | ✔ |
| g06 | Capitale de l'Australie | refus | refused | — | ✔ |

| Métrique | Valeur |
|---|---|
| Réponses correctes | **5 / 6** |
| Ancrage sur la bonne source | **0,75** (3 / 4) |
| Précision des refus | **1,00** (2 / 2) |
| Validité des citations | **1,00** (aucune référence hors bornes) |
| Latence moyenne | 85,1 s / question (CPU) |
| Durée totale du run | 510,6 s |

Les deux refus sont produits avec la phrase exacte imposée : « Je ne sais pas d'après la base de
connaissances. » — y compris pour la demande de mot de passe, alors que le retrieval avait tout de
même remonté 5 passages (scores 0,53–0,57) : le pipeline refuse parce qu'aucune phrase n'est
soutenue, pas parce qu'il n'a rien trouvé.

## 5. Analyse des échecs

**g03 — CVE jumelle.** La question Log4Shell remonte `CVE-2021-45046` (3ᵉ, score 0,652) et non
`CVE-2021-44228`. Ce n'est pas un bug d'indexation : les deux CVE Log4j2 ont des descriptions
quasi identiques, et la question est posée en français sur une base en anglais. En SOC, cette
confusion est **coûteuse** : mauvaise CVE = mauvais correctif. Piste : filtrer par identifiant
lorsqu'il est présent dans la question, ou reranker avec un modèle cross-encoder (prévu en S6).

**g02 — attribution mixte.** La bonne source (`T1021.001`) est citée, mais la première phrase est
rattachée à `T1021.003` (DCOM), sémantiquement très proche. L'ancrage est validé, la précision
phrase-à-phrase ne l'est pas.

**Forme des réponses.** Le modèle produit des listes à puces ; le découpage en phrases laisse des
artefacts (`1 [1].`). Nettoyage prévu : normalisation des listes avant attribution.

## 6. Performance — point bloquant pour la démo

1,5 milliard de paramètres sur CPU : **85 s en moyenne par réponse** (157 s pour la première, qui paie
le chargement du modèle ; 37–46 s pour les refus, dont la réponse est courte). En bfloat16, la machine
émulait l'arithmétique et descendait à ~0,35 token/s : le float32 est **plusieurs fois plus rapide** ici.

Recommandation : exécuter la génération sur GPU (Colab, comme Fati) pour la démonstration, et garder
le CPU pour le retrieval et les tests automatisés.

## 7. Reproductibilité

```bash
python scripts/collect_kb.py && python scripts/build_index.py --rebuild

python scripts/rag_demo.py "How is Kerberoasting detected?"        # une question
python scripts/rag_demo.py --stub "test"                            # sans modèle

python scripts/eval_generation.py --dtype float32 --max-new-tokens 100
python scripts/eval_generation.py --stub                            # harnais seul
python scripts/eval_generation.py --no-attribute                     # sortie modèle brute
```

Résultats : `results/week4_generation_tests.json`.

## 8. Tests automatisés

10 tests (`tests/test_pipeline.py`), sans réseau ni poids de modèle :

- numérotation des sources à partir de 1 et présence du contexte dans le prompt ;
- réponse citée acceptée, réponse non citée traitée comme refus ;
- citation hors bornes rejetée (`[7]` avec 5 passages) ;
- index vide → refus sans appel au modèle ;
- attribution a posteriori : ajout de citations, seuil non atteint → refus, désactivation possible ;
- budget de contexte respecté.

## 9. Suite (semaine 5)

Brancher le Graph-RAG de Karima derrière la même interface : le pipeline accepte déjà n'importe quelle
source de passages, il suffit d'ajouter les faits du KG au contexte et de distinguer leur origine
(`[V1]` vecteurs, `[K1]` graphe) dans l'attribution.

# Intégration — les agents branchés sur la base de connaissances

> Objectif : qu'une alerte Wazuh produise une réponse **citée**, en réutilisant
> le corpus de la semaine 2 et le retrieval de la semaine 3.
>
> Ajouts : `src/cybersoc/integration/{knowledge,agents_kb}.py`,
> `scripts/alert_rag_demo.py`, `tests/test_integration_kb.py`, ce document.
> Une seule ligne modifiée dans un fichier de Chayma :
> `ToolResult.origin` accepte désormais `"vector"` (le contrat `Evidence` le
> prévoyait déjà, le toolbox ne le permettait pas).

## 1. Ce que ça change

Avant : le triage classait l'alerte, l'investigation interrogeait des outils
mockés (alertes liées, réputation IP, logs, activité utilisateur). L'analyste
recevait une catégorie et des constats — mais aucun passage de la base cyber.

Après : la même investigation dispose d'un cinquième outil,
`search_knowledge_base`, et rend des passages numérotés avec leur identifiant
(`T1110`, `CVE-2024-38080`, `CWE-354`) et leur score.

```
alerte → triage → [ kb.search ] → outils logs → constats + passages cités
```

## 2. Le contrat, et pourquoi il tient en une classe

Les agents ne connaissent pas Chroma. Ils connaissent un protocole :

```python
class KnowledgeBase(Protocol):
    def search(self, query: str, top_k: int = 5) -> list[Source]: ...
```

Deux implémentations :

| Implémentation | Usage | Score |
|---|---|---|
| `VectorKnowledgeBase(VectorRAG)` | production : mêmes embeddings, même index que l'API | similarité cosinus ∈ [0, 1] |
| `LexicalKnowledgeBase(chunks.jsonl)` | démo et tests hors ligne, avant téléchargement de l'index | BM25 brut (non comparable au cosinus) |

C'est ce qui permet de tester l'intégration sur une machine sans modèle
d'embedding, sans que le code des agents change d'une ligne.

## 3. Résultat mesuré sur les trois alertes du lab

Corpus réel : 7 148 passages. Modèle de triage : stub (pas de GPU).

| Alerte | Triage (stub) | 1ᵉʳ passage | Lecture |
|---|---|---|---|
| `lab-5760` brute-force SSH | brute_force / medium / T1110 | **T1110 — Brute Force** (19,30) | correct |
| `lab-550` intégrité de fichier | benign / low / none | **CWE-354 — Improper Validation of Integrity Check Value** (16,52) | famille correcte |
| `lab-5902` création de compte | privilege_escalation / high / T1548 | T1098.003 — Additional Cloud Roles (16,31) | voir ci-dessous |

Le troisième cas est instructif et n'est pas maquillé : la bonne réponse est
`T1136` (Create Account), mais le **stub de triage** annonce
`privilege_escalation / T1548`. La requête de retrieval est construite à partir
de ce verdict, donc elle cherche du contenu d'élévation de privilèges et ramène
`T1098.003`. Le retrieval n'est pas fautif : c'est la chaîne amont qui l'est.
Avec le modèle fine-tuné de Fati (technique MITRE 22,5 % → 100 % sur
`alerts_cyber`), la requête serait juste.

C'est aussi la démonstration qu'un pipeline RAG n'améliore pas un mauvais
classifieur : il l'amplifie proprement.

## 4. Coût

| Mesure | Valeur |
|---|---|
| `kb.search` sur 7 148 passages (BM25, Python) | 10 – 38 ms selon le cache |
| Exécution complète d'une alerte (triage + 4 outils + KB) | 16 – 47 ms |
| Budget d'étapes | 6 (4 outils + KB + fin), refus au-delà |

Le budget de l'investigation passe de 5 à 6 **uniquement** dans cette
intégration : les quatre outils historiques plus la recherche documentaire
demandent une étape de plus. Le plafond reste vérifié par le test
`test_run_alert_produces_a_cited_result`.

## 5. Utilisation

```bash
python scripts/alert_rag_demo.py                     # lab-5760, 3 passages
python scripts/alert_rag_demo.py --alert lab-550     # un autre scénario du lab
python scripts/alert_rag_demo.py --top-k 5 --json results/week8_alert_rag_demo.json
```

En production, une ligne change :

```python
from cybersoc.integration import VectorKnowledgeBase, run_alert
kb = VectorKnowledgeBase(rag)      # rag = VectorRAG(store, llm)
result = run_alert(alert, kb=kb, llm=llm, tracer=tracer)
```

## 6. Limites

1. **Le triage n'est pas encore augmenté par le RAG.** Seule l'investigation
   consulte la base. Injecter des passages dans le prompt de triage est la suite
   logique, mais cela change le prompt de Chayma : à décider avec elle.
2. **Le score BM25 n'est pas un cosinus.** Un tableau qui mélange les deux
   serait faux ; la démo l'indique dans le JSON (`knowledge_backend: "bm25"`).
3. **Pas d'évaluation chiffrée de l'apport.** On mesure que les passages sont
   trouvés et cités, pas que l'analyste tranche mieux. Il faudrait un jeu
   d'alertes annotées « bonne page ATT&CK » — c'est un travail de Fati.
4. **Le stub de triage** limite la démonstration hors ligne : les chiffres de
   qualité ne veulent rien dire tant que le vrai modèle n'est pas branché.

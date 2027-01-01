# Semaine 2 — Agent de triage avec outils simulés

> Fichiers ajoutés : `triage.py`, `mocks.py`, tests, script de démonstration. Fichiers modifiés : `state.py`
> (champ `asset_criticality`), `agents_workflow.md` (règle de fermeture) et le README du dossier `agents/`.

## 1. Objectif

Classer une alerte Wazuh normalisée (catégorie, sévérité, technique MITRE, explication) avec le modèle fine-tuné, puis décider si
elle est fermée ou envoyée à l'investigation. Le modèle fine-tuné n'étant pas encore servi (prévu en semaine 7), l'agent est
développé et testé avec un modèle simulé et un outil simulé ; les deux seront remplacés sans modifier l'agent.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/cybersoc/agents/triage.py` | prompt, analyse de la sortie, agent, nœud LangGraph, règle de routage |
| `src/cybersoc/agents/mocks.py` | outil simulé `get_asset_criticality`, modèle simulé `StubTriageLLM`, `ScriptedLLM` pour les tests |
| `tests/test_agents_triage.py` | 41 tests |
| `scripts/agents_triage_demo.py` | démonstration sur les alertes du laboratoire, ou score sur un fichier au format du jeu d'évaluation |

## 3. Fonctionnement

```
Alert (dict) -> Alert.to_text() -> alert_prompt() -> LLM.generate() -> parse_triage_output()
             -> validation MITRE -> TriageResult -> entrée d'audit (AgentOutput)
```

1. L'outil `get_asset_criticality(hostname)` donne la criticité de la machine (simulé ; viendra de `Host.criticality` dans Neo4j).
2. Le prompt est construit, le modèle est appelé (génération gloutonne, 150 tokens maximum).
3. La sortie est analysée. Si elle est inutilisable, **une** nouvelle tentative montre au modèle sa propre réponse et rappelle le format
   (une génération gloutonne répéterait sinon exactement la même réponse).
4. La technique MITRE est comparée à `evaluation/data/mitre_attack_ids.txt`.
5. Le résultat est validé par `TriageResult`, et une entrée d'audit est produite (modèle, latence, appels d'outils, tentatives).

## 4. Même prompt que le modèle fine-tuné

Le modèle a été entraîné avec le prompt exact de `alert_prompt` (`evaluation/evaluate.py`). `triage.py` reprend ce prompt et les règles
d'analyse (`parse_alert`, `unsupported_entities`) à l'identique. Les listes y sont écrites comme des listes Python, point qui change
le texte du prompt. Le test `test_parity_with_evaluate_py` importe le vrai `evaluate.py` et compare le prompt et la sortie de
l'analyse sur dix réponses types : si l'un des deux fichiers change, le test échoue.

## 5. Robustesse et sécurité

| Risque | Traitement |
|---|---|
| Sortie du modèle hors format | une tentative de réparation, sinon résultat `None` et entrée d'audit avec l'erreur |
| Technique MITRE inventée (T1487 au lieu de T1486, constat du benchmark) | remplacée par `none`, valeur d'origine gardée dans `mitre_corrected_from` |
| Entités inventées dans l'explication (IP, CVE, machine) | listées dans `unsupported_entities` (indicateur d'hallucination) |
| Panne de l'outil de criticité | l'erreur est journalisée, le triage continue |
| Triage inutilisable | l'alerte part en investigation, jamais fermée |
| Alerte mal formée | exception (on ne perd pas une alerte en silence) |

## 6. Règle de routage (`route_after_triage`)

Une alerte est **à faible risque** si sa sévérité est `low`, ou si elle est `benign` avec une sévérité `low` ou `medium`
(`benign` avec `high` ou `critical` est contradictoire). Elle est fermée seulement si, en plus :

- la machine n'est pas de criticité `high` ou `critical` ;
- le niveau Wazuh est inférieur à 7 (`WAZUH_LEVEL_NO_CLOSE`) ;
- le modèle ne répond pas `none` alors que Wazuh a associé une technique MITRE.

Dans tous les autres cas, l'alerte va à l'investigation.

Pourquoi ces garde-fous : sur les alertes du laboratoire, le modèle simulé classe « Integrity checksum changed » (niveau 7, T1565)
et « Wazuh agent stopped » (T1562.001) comme bénignes. Le vrai modèle peut faire de même, car ses 8 catégories ne couvrent pas
l'intégrité de fichiers ni l'évasion de défense. Fermer une alerte sur la seule parole du modèle est risqué.

## 7. Lancer

```bash
pytest tests/test_agents_triage.py -v
python scripts/agents_triage_demo.py
python scripts/agents_triage_demo.py --jsonl evaluation/data/alerts_cyber.jsonl
```

Avec le modèle simulé, les scores du second appel ne prouvent que le bon fonctionnement du code. Dès que le modèle fine-tuné sera
servi, la même commande mesurera l'agent réel.

## 8. Limites et points à confirmer

- Le modèle simulé est un jeu de mots-clés, pas un modèle : ne pas citer ses scores dans le rapport.
- Les 8 catégories du jeu d'évaluation ne couvrent pas toutes les alertes du laboratoire (intégrité de fichiers T1565, évasion de défense T1562.001,
  suppression de compte T1531, comptes valides T1078). À discuter avec l'équipe modèles : ajouter des catégories ou accepter le routage prudent.
- Les valeurs de `Host.criticality` (low, medium, high, critical) sont une hypothèse : à confirmer avec l'équipe KG.
- Le modèle fine-tuné demande un GPU : l'agent l'appellera par HTTP (interface `LLM`, semaine 7).
- La convention de sévérité vient du jeu `alerts_cyber.jsonl` et peut différer de celle des alertes du laboratoire.

## 9. Suite (semaine 3)

Agent d'investigation : outils simulés (alertes liées, journaux, réputation d'IP), boucle limitée à 5 itérations, entrée d'audit à
chaque appel d'outil.

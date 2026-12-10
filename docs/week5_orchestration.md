# Semaine 5 : agents de risque et de réponse, orchestration complète (Chayma)

> Fichiers ajoutés : `risk.py`, `response.py`, `workflow.py`, tests, script de démonstration. Fichiers modifiés : `schemas.py` (champs `facts` et `signals`),
> `tools.py`, `investigation.py` et `kg_agent.py` (ils renseignent `facts`), `agents_workflow.md`, `agents_interfaces.md` (sections 5, 9 et 11) et le README du dossier `agents/`.

## 1. Objectif

Relier tous les agents en un seul graphe : une alerte entre, une action est **proposée**, un humain décide, l'exécution est revalidée, et chaque étape est journalisée.
Le graphe se met en pause à l'approbation et reprend quand la décision arrive, par exemple dans deux requêtes d'API différentes.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/cybersoc/agents/risk.py` | score de risque de 0 à 100, signaux, justification |
| `src/cybersoc/agents/response.py` | propose une action valide ; n'exécute rien |
| `src/cybersoc/agents/workflow.py` | graphe complet, approbation, exécution simulée, audit, `SOCWorkflow` |
| `tests/test_agents_workflow.py` | 48 tests |
| `scripts/agents_workflow_demo.py` | le scénario complet (approuvé, rejeté ou arrêté à la demande) |

## 3. Parcours

`triage` → fermeture ou `investigation` → `rag` et `kg` en parallèle → `risk` → `response` → `approval` (pause) → `execute` → `audit`.
Le diagramme est dans `docs/agents_workflow.md`. Le thread du graphe est l'identifiant de l'alerte : la route d'approbation peut être `/incidents/{alert_id}/approval`.

## 4. Agent de risque

Pas de modèle : le score doit être reproductible et chaque point expliqué.

| Élément | Points |
|---|---|
| sévérité du triage : low, medium, high, critical | 10, 30, 50, 70 |
| criticité de la machine : low, medium, high, critical | 0, 5, 10, 15 |
| niveau Wazuh | 0 à 15 |
| connexion réussie après des échecs | 20 |
| nouveau compte créé | 15 |
| agent de sécurité arrêté | 15 |
| IP source malveillante | 15 |
| commande privilégiée (sudo) | 10 |
| IP source suspecte | 8 |
| technique utilisée par des groupes connus | 5 |
| vulnérabilité CVSS de 7 ou plus sur la machine | 5 |

Le score est plafonné à 100 ; niveaux : moins de 25 `low`, 25 `medium`, 50 `high`, 75 `critical`. Si le triage est inutilisable, le niveau Wazuh sert de repli pour ne
jamais sous-estimer une alerte. Les signaux viennent des champs `facts` des preuves (valeurs structurées), pas d'une lecture du texte. Sur l'alerte du laboratoire :
95 sur 100, `critical`.

## 5. Agent de réponse

Des candidats, du plus protecteur au moins protecteur ; le premier qui passe le schéma `ResponseAction` et la politique est proposé, les autres sont journalisés.

| Candidat | Condition | Risque de l'action |
|---|---|---|
| `isolate_host` (machine de l'alerte) | niveau `high` ou `critical`, avec connexion réussie après échecs ou nouveau compte | high |
| `block_ip` (IP source de l'alerte) | niveau `medium` ou plus, et une IP source | medium |
| `collect_logs` (machine) | niveau différent de `low` | low |
| `create_ticket` (identifiant de l'alerte) | toujours | low |

La cible vient toujours de l'alerte ; la machine attaquée (`dst_ip`) et les cibles protégées (le manager Wazuh) ne sont jamais visées. `create_ticket` est toujours valide : il y a
toujours une proposition sûre. Sur l'alerte du laboratoire : `isolate_host` sur `victime-ubuntu`.

## 6. Approbation et reprise

```python
wf = build_mock_workflow()
run = wf.start(alert)                  # s'arrête à "awaiting_approval" ; run.pending = la demande
run = wf.resume(alert_id, decision)    # décision : alert_id, decision, approver, comment
```

Formats dans `docs/agents_interfaces.md`, section 9. Une décision invalide, sans approbateur, ou pour une autre alerte vaut un **rejet**, journalisé. `start` refuse une alerte
mal formée et un deuxième démarrage pour la même alerte ; `resume` refuse un workflow qui n'attend rien.

## 7. Exécution (simulée cette semaine)

Rien n'est exécuté (`executed` est toujours faux). Le nœud `execute` revalide l'action (schéma puis politique) avant d'enregistrer un `dry_run_recorded` : une action modifiée dans l'état,
ou visant une cible protégée, est `refused` même si elle a été approuvée. Sans approbation : `skipped`. Le bac à sable arrive en semaine 6.

## 8. Lien avec la sécurité du sujet (section 3)

| Point du sujet | Mesure | Test |
|---|---|---|
| Excessive Agency | l'agent propose seulement ; approbation humaine obligatoire (`requires_approval` ne peut pas être faux) ; pause du graphe | `test_workflow_pauses_for_approval_and_executes_nothing` |
| Output Validation | schéma strict, liste d'actions autorisées, politique, seconde validation à l'exécution | `test_execute_refuses_a_tampered_action_even_if_approved` |
| Insecure Tool Use | cibles toujours tirées de l'alerte et filtrées ; machine attaquée et manager protégés | `test_unsafe_block_targets_are_rejected_and_logged` |
| Fail-safe | approbation floue vaut rejet ; triage inutilisable n'abaisse pas le risque | `test_unclear_approvals_count_as_rejections` |
| Auditability | une entrée par étape et une synthèse finale | `test_approved_action_is_recorded_as_dry_run` |

## 9. Lancer

```bash
pytest tests/test_agents_workflow.py -v
python scripts/agents_workflow_demo.py
python scripts/agents_workflow_demo.py --decision rejected
```

## 10. Limites et points à confirmer

- Les poids du barème de risque sont un choix de conception, sans vérité terrain : à discuter avec l'équipe et à justifier ou calibrer dans le rapport.
- Les identifiants de règles Wazuh (5760, 5715, 5902, 5402, 506) viennent du laboratoire ; ils sont une configuration à étendre.
- Le point de contrôle est en mémoire, valable pour un seul processus ; un point de contrôle persistant sera nécessaire derrière l'API.
- Une seule action est proposée par alerte ; l'approbateur ne peut pas choisir une alternative.
- L'identité de l'approbateur doit venir de l'authentification de l'API, pas d'un champ libre.
- Les routes d'API sont des propositions pour Sakina, pas du code livré ici.
- Tout est testé avec des modules simulés ; l'intégration avec le modèle de Fati, l'index de Maroua et le graphe de Karima reste à faire.

## 11. Suite (semaine 6)

Réponse automatisée : exécuteur en bac à sable (journal des actions, annulation), politique renforcée (par exemple exiger que la cible de `block_ip` soit l'IP source de l'alerte), et décision
d'approbation liée à l'identité authentifiée.

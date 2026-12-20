# Semaine 6 : réponse automatisée en bac à sable (Chayma)

> Fichiers ajoutés : `policy.py`, `sandbox.py`, tests, script de démonstration. Fichiers modifiés : `workflow.py` (exécuteur, aperçu, autorisation, annulation),
> `response.py` (politique du contexte), `test_agents_workflow.py` (un test), `agents_workflow.md`, `agents_interfaces.md` et le README du dossier `agents/`.

## 1. Objectif

Une action approuvée par un humain est appliquée dans un **environnement simulé**, de façon vérifiée, journalisée et annulable. Le sujet demande des actions « structurées et auditables, exécutées
d'abord seulement dans un bac à sable contrôlé, avec approbation humaine » : c'est ce que cette semaine met en place.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/cybersoc/agents/policy.py` | `check_action_policy` : l'action est-elle permise pour cette alerte et ce niveau de risque ? |
| `src/cybersoc/agents/sandbox.py` | `SandboxExecutor` (exécution simulée, idempotente, annulable) et `ActionLog` (journal à chaînage de hachages) |
| `src/cybersoc/agents/workflow.py` | aperçu avant approbation, approbateurs autorisés, exécution, `SOCWorkflow.undo` |
| `tests/test_agents_sandbox.py` | 36 tests |
| `scripts/agents_sandbox_demo.py` | approbation refusée, approbation acceptée, annulation, falsification du journal |

## 3. Le bac à sable

C'est une **simulation** : il modifie un modèle en mémoire (pare-feu, machines isolées, comptes désactivés, tickets). Il n'exécute aucune commande, n'ouvre aucune connexion et n'écrit
aucun fichier, sauf le journal si on lui donne un chemin. Un exécuteur réel (par exemple la réponse active de Wazuh) devra offrir les mêmes méthodes `execute`, `undo` et `describe` et sera à
relire séparément.

| Action | Effet simulé | Annulable |
|---|---|---|
| `block_ip` | adresse ajoutée à la liste de blocage | oui |
| `isolate_host` | machine ajoutée à la liste d'isolement | oui |
| `disable_user` | compte désactivé | oui |
| `create_ticket` | ticket ouvert (annulé en cas d'annulation) | oui |
| `collect_logs` | collecte demandée | non (rien à défaire) |

Règles : une action `dry_run` est enregistrée sans rien changer ; **l'approbation lève `dry_run`** ; exécuter deux fois la même action ne change rien (`already_applied`).

## 4. Politique renforcée

La semaine 5 vérifiait la forme de l'action et les cibles protégées. Une action bien formée mais **fausse** passait : par exemple `block_ip` sur `8.8.8.8` est une adresse valide, non protégée,
mais ce n'est pas celle de l'alerte. `check_action_policy` ajoute :

| Règle | Exemple refusé |
|---|---|
| l'action appartient à l'alerte | action d'une autre alerte, ou sans `alert_id` |
| la cible est le champ prévu de l'alerte | `block_ip` hors `src_ip`, `isolate_host` hors `hostname` |
| la machine attaquée et le manager Wazuh ne sont jamais visés | `block_ip` sur `dst_ip` |
| niveau de risque minimal | `isolate_host` avec un risque `medium` |

Elle s'applique à la proposition (agent de réponse) et de nouveau juste avant l'exécution : une action modifiée dans l'état est refusée même si elle a été approuvée.

## 5. Approbateurs autorisés

`build_workflow(authorize=...)` accepte une fonction `authorize(approver, action)` ; `allowlist("analyst1", "lead")` en est une version simple. Un approbateur non autorisé, ou une fonction qui
échoue, donne un **rejet** journalisé (qui a essayé, et pourquoi). L'annulation demande la même autorisation. Ce n'est pas une vérification d'identité : l'API doit fournir `approver` à partir du jeton
JWT authentifié, jamais depuis le corps de la requête.

## 6. Annulation

`workflow.undo(alert_id, actor, reason)` annule l'action exécutée, une seule fois. Elle est refusée (`UndoError`) si l'action est inconnue, non annulable ou déjà annulée. L'annulation est elle-même
journalisée et ajoutée à la piste d'audit du workflow.

## 7. Journal à chaînage de hachages

Chaque exécution et chaque annulation devient une entrée contenant le hachage de l'entrée précédente. `verify()` détecte la modification ou la suppression d'une entrée intermédiaire ; un fichier
altéré est refusé au rechargement, et `SandboxExecutor.from_log` reconstruit l'état du bac à sable après un redémarrage.

## 8. Lien avec la sécurité du sujet (section 3)

| Point du sujet | Mesure | Test |
|---|---|---|
| Excessive Agency | approbation humaine obligatoire, approbateurs autorisés, politique par alerte et par risque, bac à sable seul | `test_only_authorized_approvers_can_approve_or_undo` |
| Insecure Tool Use | exécuteur qui n'accepte que des `ResponseAction` validées ; aucune commande ni connexion | `test_only_validated_actions_are_accepted` |
| Output Validation | validation du schéma puis de la politique, deux fois | `test_execute_refuses_a_well_formed_action_for_the_wrong_target_even_if_approved` |
| Auditability | journal chaîné, acteur et alerte dans chaque entrée, annulation tracée | `test_log_chain_is_verifiable_and_detects_tampering` |
| Robustesse | un exécuteur qui échoue ne casse pas le workflow | `test_a_failing_executor_does_not_break_the_workflow` |

## 9. Lancer

```bash
pytest tests/test_agents_sandbox.py -v
python scripts/agents_sandbox_demo.py
```

## 10. Limites

- Le bac à sable simule : il ne prouve pas qu'une action réelle (pare-feu, isolation) fonctionnerait. Un exécuteur réel est un chantier à part, avec sa propre revue.
- Le chaînage de hachages est **résistant à la falsification visible**, pas infalsifiable : supprimer les dernières entrées ou réécrire tout le fichier n'est pas détecté. Pour une vraie preuve, utiliser un stockage en écriture unique.
- L'état du bac à sable est en mémoire et pour un seul processus ; l'état du workflow aussi (point de contrôle en mémoire).
- L'autorisation est une liste ou une fonction fournie par l'API ; elle ne remplace pas l'authentification.
- Une seule action est proposée par alerte ; les actions `disable_user` ne sont proposées par aucune règle pour l'instant (la politique les gère déjà).

## 11. Suite (semaine 7)

Intégration avec les vrais modules (modèle de Fati servi en HTTP, index de Maroua, graphe de Karima, API de Sakina) et expériences : agent unique contre multi-agents, avec et sans RAG.

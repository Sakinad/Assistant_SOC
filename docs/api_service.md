# API — exposer le workflow SOC

> Cinq routes, un jeton, aucune dépendance GPU. Objectif : que le dashboard et la
> démo puissent piloter le workflow sans passer par un script.

## Démarrage

```bash
# API ouverte (lab seulement)
python scripts/serve_api.py

# avec jeton
export CYBERSOC_API_TOKEN="secret"        # PowerShell : $env:CYBERSOC_API_TOKEN="secret"
python scripts/serve_api.py

# avec l'index Chroma au lieu du BM25
python scripts/serve_api.py --vector
```

Documentation interactive : `http://127.0.0.1:8000/docs`.

Le service démarre en **mode dégradé assumé** : modèle de triage stub, outils SOC
mockés, mais corpus réel (7 148 passages). `/health` annonce le backend de
retrieval (`bm25` ou `chroma`), il n'y a donc pas d'ambiguïté sur ce qui tourne.

## Routes

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/health` | état, version, backend, mode d'authentification |
| POST | `/alerts` | démarre le workflow, renvoie un `thread_id` et l'action en attente |
| GET | `/alerts/{id}` | état courant : triage, preuves citées, risque, audit |
| POST | `/alerts/{id}/decision` | `approved` ou `rejected`, avec approbateur |
| GET | `/knowledge/search?q=&top_k=` | recherche documentaire directe |

Toutes les routes sauf `/health` exigent `Authorization: Bearer <token>` quand
`CYBERSOC_API_TOKEN` est défini. Sans jeton, `/health` répond `"auth": "open"`.

## Exemple complet

```bash
curl -s localhost:8000/alerts -H "Authorization: Bearer secret" \
  -H "Content-Type: application/json" \
  -d '{"alert_id":"lab-5760","hostname":"victime-ubuntu","rule_id":"5760",
       "rule_desc":"sshd: authentication failed.","src_ip":"192.168.56.20","user":"root"}'
```

```json
{
  "thread_id": "lab-5760",
  "status": "awaiting_approval",
  "triage": {"category": "brute_force", "severity": "medium", "mitre": "T1110"},
  "knowledge": [{"ref": "T1110", "title": "Brute Force", "score": 19.302}],
  "risk": {"score": 45, "level": "medium"},
  "proposed_action": {"action_type": "block_ip", "target": "192.168.56.20",
                      "requires_approval": true},
  "pending": {"type": "approval_request"}
}
```

```bash
curl -s -X POST localhost:8000/alerts/lab-5760/decision \
  -H "Authorization: Bearer secret" -H "Content-Type: application/json" \
  -d '{"decision":"approved","approver":"maroua"}'
```

Réponse : `status: completed`, `approval: approved`, `execution_result.executed: true`
(exécution dans le sandbox, journal chaîné par hash).

## Règles de comportement

| Situation | Réponse |
|---|---|
| alerte sans `alert_id` ou `hostname` | 422 |
| `thread_id` inconnu | 404 |
| décision sur un run déjà terminé | 409 |
| jeton absent ou faux | 401 |
| décision `rejected` | 200, `execution_result.executed = false` |

Le refus est un résultat normal, pas une erreur : le workflow se termine en
`completed` avec `approval: rejected` et un enregistrement `skipped`. C'est le
comportement attendu d'un SOC — ne rien faire est une décision.

## Ce qui reste hors de l'API

- **Pas de persistance** : les runs vivent en mémoire du processus (le
  checkpointer LangGraph garde l'état du graphe, pas l'index des threads). Un
  redémarrage perd la liste ; les démos doivent tourner dans une seule session.
- **Pas de multi-utilisateur** : un jeton unique, pas de rôles. Pour un vrai
  déploiement : OIDC + rôles `analyst` / `approver`.
- **Le modèle reste un stub.** L'API est prête pour le modèle fine-tuné de Fati
  (`triage_llm=` dans `build_workflow`), mais rien n'est branché ici.

## Tests

10 tests (`tests/test_api.py`) : authentification, démarrage, relecture,
approbation, refus, double décision, alerte incomplète, recherche, mode sans
jeton. Suite complète : 305 tests.

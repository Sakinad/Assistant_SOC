# Semaine 3 : agent d'investigation avec outils simulés (Chayma)

> Fichiers ajoutés : `investigation.py`, `tools.py`, tests, script de démonstration. Fichiers modifiés :
> `agents_workflow.md` (ligne du nœud et règles) et le README du dossier `agents/`.

## 1. Objectif

Après le triage, rassembler des preuves sur l'alerte avec des outils en lecture seule, en **5 tentatives au maximum**, et laisser une entrée
d'audit par appel d'outil. Les outils sont simulés sur le scénario du laboratoire Wazuh (brute force SSH, connexion réussie, création
d'utilisateur, sudo) ; ils seront remplacés par les vrais services sans modifier l'agent.

## 2. Fichiers

| Fichier | Rôle |
|---|---|
| `src/cybersoc/agents/tools.py` | 4 outils simulés, modèles d'arguments stricts, jeu de données du laboratoire |
| `src/cybersoc/agents/investigation.py` | planificateurs, boucle d'investigation, nœud LangGraph |
| `tests/test_agents_investigation.py` | 28 tests |
| `scripts/agents_investigation_demo.py` | triage puis investigation sur l'alerte du laboratoire |

## 3. Les outils

| Outil | Rôle | Sera remplacé par |
|---|---|---|
| `get_related_alerts(alert_id, window_minutes)` | alertes de la même machine ou de la même IP source, dans une fenêtre de temps | API de Sakina (`/incidents/{id}/investigate`) |
| `search_logs(query, hostname, limit)` | lignes de journal contenant un texte | magasin de journaux Wazuh |
| `lookup_ip_reputation(ip)` | verdict de réputation d'une adresse | flux de renseignement sur les menaces (Karima) |
| `get_user_activity(username)` | alertes qui concernent un compte | base d'alertes ou graphe de connaissances |

## 4. La boucle

```
planificateur -> étape (outil + arguments, ou "finish")
              -> vérification : outil autorisé ? appel déjà fait ?
              -> outil (arguments validés) -> résultat -> constats + preuves + entrée d'audit
              -> recommence, au plus 5 tentatives
```

Deux planificateurs :

- `RulePlanner` : politique fixe (alertes liées, réputation de l'IP, journaux, activité du compte, fin). Aucun modèle nécessaire.
- `LLMPlanner` : un petit modèle choisit chaque étape en JSON ; si sa réponse est inutilisable, la règle prend le relais.
  Le modèle d'investigation n'est pas encore servi (semaine 7) : les tests utilisent un modèle scripté.

Le planificateur n'est **pas de confiance** : la boucle est la frontière de sécurité.

## 5. Sécurité (section 3 du sujet)

| Risque | Mesure | Test |
|---|---|---|
| Insecure Tool Use | liste d'outils autorisés ; `block_ip` ou tout autre nom est refusé et journalisé | `test_hijacked_planner_cannot_run_a_forbidden_tool` |
| Arguments dangereux | modèles stricts : champs inconnus interdits, plages et caractères vérifiés (`;`, `\|`, `$`... refusés) | `test_toolbox_refuses_unsafe_calls` |
| Prompt injection indirecte (texte dans un journal) | les résumés d'outils ne contiennent jamais de texte brut de journal ; le texte envoyé au modèle est nettoyé (sans `<` ni `>`, une ligne, 300 caractères) et placé dans `<OBSERVATIONS>` | `test_llm_planner_prompt_fences_untrusted_text` |
| Excessive Agency | l'investigation n'a que des outils en lecture seule ; aucune action de réponse n'y existe | `test_toolbox_refuses_unsafe_calls` |
| Boucle infinie | plafond de 5 tentatives, les appels refusés ou répétés comptent aussi | `test_iteration_cap_is_enforced` |
| Panne d'un outil ou du planificateur | résultat d'échec journalisé, l'enquête continue ou s'arrête proprement | `test_failed_tool_is_reported_and_the_loop_continues`, `test_planner_crash_is_contained` |
| Auditabilité | une entrée `AgentOutput` par tentative (outil, arguments, résultat, refus éventuel, latence) et une entrée finale | `test_full_investigation_with_rules` |

## 6. Résultat sur l'alerte du laboratoire

```
17 alertes liées dans +/-60 min (même machine ou même IP source) : règle 5760 x14, 5715 x1, 5902 x1, 5402 x1
IP 192.168.56.20 : adresse interne, pas de réputation externe
16 lignes de journal contiennent '192.168.56.20'
Compte root : 17 alertes (échecs d'authentification x15, succès x1, sudo x1)
```

L'enquête fait apparaître la suite de l'attaque : après les échecs, une connexion réussie (règle 5715), la création d'un utilisateur (5902) et
un sudo (5402). C'est l'information que l'agent de risque et l'agent de réponse utiliseront en semaine 5.

## 7. Lancer

```bash
pytest tests/test_agents_investigation.py -v
python scripts/agents_investigation_demo.py
```

## 8. Limites et points à confirmer

- Les outils et les données sont simulés : les résultats ne prouvent que le bon fonctionnement du code, pas la qualité de l'enquête.
- `get_related_alerts` cherche l'alerte par identifiant : avec l'API réelle, vérifier que l'identifiant existe dans la base de Sakina.
- Les agents RAG et KG (semaine 4) s'ajouteront comme sources de preuves ; la réputation d'IP viendra de l'agent Threat Intelligence de Karima.
- Un planificateur fondé sur un modèle n'a pas été évalué : à comparer avec la règle fixe dans l'expérience Single-Agent contre Multi-Agent.

## 9. Suite (semaine 4)

Agents RAG et KG : récupérateurs simulés derrière la même interface que `VectorRAG.retrieve()` de Maroua et les requêtes Cypher proposées,
puis branchement sur les vrais modules.

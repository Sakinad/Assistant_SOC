# Semaine 7 — Intégration de bout en bout et expérience Single-Agent vs Multi-Agent

> Domaine : agents et réponse. Jalon J4.
> Fichiers ajoutés : `agents/llm_client.py`, `agents/factory.py`, `agents/experiment.py`,
> `scripts/agents_experiment.py`, `tests/test_agents_llm_client.py`, `test_agents_factory.py`,
> `test_agents_experiment.py`, `test_api_identity.py`.
> Fichiers modifiés : `api/app.py`, `api/service.py` (propriété de l'équipe backend, voir §4), `docs/api_service.md`, `.env.example`.
> Aucun fichier de `agents/` existant n'est modifié : le graphe accepte déjà des branches supplémentaires
> (`extra_evidence_nodes`), il suffisait de les brancher.

## 1. Ce qui manquait pour que la chaîne tourne « pour de vrai »

| Maillon | État avant | Après la semaine 7 |
|---|---|---|
| Modèle de triage | `StubTriageLLM` (mots-clés) ; aucun client dans le dépôt pour le modèle servi | `HttpLLM` : client OpenAI-compatible (vLLM, Ollama). Une variable d'environnement le branche. |
| Assemblage | chaque script recréait le workflow à sa façon | `build_soc_workflow()` : un seul endroit, qui lit l'environnement |
| Agent Threat Intelligence | écrit mais pas dans le graphe | branché en parallèle de RAG et KG |
| Approbateur dans l'API | texte libre dans le corps de la requête | l'utilisateur authentifié (mode `users`) |
| Annulation | `SOCWorkflow.undo` existait, aucune route | `POST /alerts/{id}/undo` |
| Single vs Multi | non mesuré | script + rapport avec statistiques |

## 2. Brancher le modèle fine-tuné

```powershell
# 1. Le modèle fine-tuné est servi (exemple à adapter à sa commande réelle) :
#    vllm serve <chemin-ou-id-du-modèle-fusionné> --served-model-name cybersoc-triage --port 8000
# 2. Chez toi (.env, jamais commité) :
CYBERSOC_LLM_URL=http://localhost:8000/v1
CYBERSOC_LLM_MODEL=cybersoc-triage
```

`HttpLLM` envoie `POST {URL}/chat/completions` en décodage glouton (`temperature=0`, comme `evaluate.py`),
avec délai maximal, jusqu'à 2 nouvelles tentatives (erreurs réseau, 429, 5xx ; jamais pour un 4xx), réponse
limitée à 1 Mo, et enregistre latence et tokens (`llm.stats.summary()`).

**Si le modèle tombe**, `FailSafeLLM` renvoie une réponse vide : le triage la juge « inutilisable », le workflow
**enquête et demande à un humain** au lieu de planter ou, pire, de fermer l'alerte (testé).

**À vérifier avec l'équipe modèles** : le modèle a-t-il été entraîné avec le gabarit de chat de Qwen ? `/chat/completions`
l'applique automatiquement ; si l'entraînement utilisait un prompt brut, il faudra `/completions`.

## 3. Ne jamais confondre un mock avec le vrai module

`build_soc_workflow()` choisit le vrai module quand il est configuré, sinon un mock **et le dit** :
`info["warnings"]`, affiché par `GET /health` (`components`, `warnings`) et par la démo.

| Module | Variable | Sinon |
|---|---|---|
| Modèle | `CYBERSOC_LLM_URL` | stub à mots-clés |
| Corpus | `data/processed/chunks.jsonl` | 14 passages inventés |
| Graphe | `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` | graphe factice (le mot de passe `change-me` de `.env.example` compte comme non configuré) |
| Approbateurs | `CYBERSOC_APPROVERS=analyste1,analyste2` | tout utilisateur authentifié |

## 4. API : l'approbateur vient du jeton (point de sécurité)

Avant : `{"decision": "approved", "approver": "admin"}` suffisait, avec un jeton partagé. La piste d'audit
n'était donc fiable que si l'appelant était honnête. Maintenant, avec `CYBERSOC_API_USERS="jeton:analyste1,…"` :
l'approbateur inscrit est la personne du jeton ; un autre nom → `403` ; l'alerte reste en attente.
Le mode à jeton unique reste disponible (compatibilité) et `/health` indique `approver_source: request_body`.

> **Pour l'équipe backend** : ce sont vos fichiers, le correctif est volontairement petit (environ +120 lignes) et les 12 tests
> existants de `test_api.py` passent sans modification. Relire en priorité `require_token` et `decide`.
> **Pour l'équipe dashboard** : le dashboard envoie un champ libre `approver` (`Detail.tsx`). En mode `users` il faut
> ne plus l'envoyer (ou envoyer le nom de l'utilisateur connecté), sinon `403`.

## 5. Expérience Single-Agent vs Multi-Agent

**Question.** Découper le travail en agents spécialisés fait-il mieux qu'un seul modèle qui fait tout en un appel ?

**Protocole.** Mêmes 40 alertes étiquetées (`evaluation/data/alerts_cyber.jsonl` : 5 par catégorie,
catégorie, gravité et technique ATT&CK attendues), même modèle, mêmes mesures.

* *Single-agent* : un prompt, un appel, pas de nouvelle tentative, technique ATT&CK gardée telle quelle,
  aucune preuve, aucun score de risque. Il ferme l'alerte si `benign` ou `low`, sinon propose une action
  selon la gravité (`critical` → isoler l'hôte, `high` → bloquer l'IP, `medium` → ticket).
* *Multi-agent* : le workflow complet.

| Mesure | Pourquoi elle compte |
|---|---|
| catégorie / gravité / technique correctes | précision de classification |
| id ATT&CK inventé qui atteint l'analyste | hallucination (ex. T1487 au lieu de T1486) |
| **attaque fermée sans relecture humaine** | le coût d'une erreur est asymétrique : c'est la mesure de sécurité principale |
| alerte bénigne envoyée à un humain | charge de l'analyste |
| action proposée qui viole la politique | vérifié par la **même** `check_action_policy` pour les deux systèmes |
| preuves par alerte, appels LLM, latence | le prix de la sécurité |

Statistiques : intervalles de Wilson à 95 % et test exact de McNemar apparié.

```powershell
python scripts/agents_experiment.py                         # modèle factice : teste la chaîne
$env:CYBERSOC_LLM_URL="http://localhost:8000/v1"; python scripts/agents_experiment.py   # le vrai modèle
```

### Résultat avec le **stub** (`results/week7_single_vs_multi_stub.md`)

| Mesure | Single | Multi |
|---|---|---|
| Catégorie correcte | 17/40 (42 %) | 17/40 (42 %) |
| Attaque fermée sans humain | 23/35 (66 %) | 23/35 (66 %) |
| Bénin envoyé à un humain | 0/5 | 1/5 |
| Action hors politique | 0/12 | 0/13 |
| Preuves par alerte | 0 | 1,7 |
| Latence moyenne | 0,1 ms | 13,5 ms |

**Lecture honnête.**

1. **Le stub n'est pas un modèle** : ce tableau vérifie la chaîne, pas l'IA. Les chiffres du vrai modèle
   viendront en relançant le script avec `CYBERSOC_LLM_URL`.
2. À modèle égal, les deux systèmes classent **à l'identique** (aucune paire discordante, p = 1,0) :
   l'architecture ne crée pas de connaissance que le modèle n'a pas. Un RAG « amplifie proprement » un mauvais
   classifieur, il ne le corrige pas (déjà noté dans `docs/integration_rag_agents.md`).
3. Même constat sévère pour les deux : **66 % des attaques sont fermées sans humain**, parce que ces alertes
   ne portent ni niveau Wazuh ni technique mappée, donc aucun signal indépendant du modèle ne rattrape son erreur.
   Dans un vrai SOC les alertes Wazuh ont un niveau et une règle ; ce biais du jeu de test est à dire dans le rapport.
4. Ce que l'architecture apporte, ce sont des **garde-fous testés** et non de la précision : l'id ATT&CK
   inventé est neutralisé (`test_an_invented_technique_…`), une alerte de niveau Wazuh 12 jugée « bénigne » est
   quand même relue (`test_the_multi_agent_escalates_…`), une action sur un hôte protégé est refusée
   (`test_the_single_agent_can_target_a_protected_host_…`). Ces trois cas sont des scénarios construits à la
   main : ils montrent un mécanisme, pas une fréquence.
5. Avec 40 alertes, les intervalles sont larges (ex. 28 %–58 %). Une différence « non significative » n'est
   pas une différence « absente ».

## 6. Limites et décisions à prendre

* **Le RAG n'alimente pas le prompt de triage** (seul le nœud d'évidence le consulte). Le faire toucherait le
  prompt entraîné : à décider ensemble, puis à mesurer avec ce même script.
* Le jeu de test n'a pas de « bonne action attendue » : on mesure la **sûreté** des actions, pas leur justesse.
* `Alert.to_text()` ajoute « on host … » aux textes libres du jeu de test : léger décalage avec le texte vu à
  l'entraînement. À mesurer côté équipe modèles si l'écart de score paraît étrange.
* Threat Intelligence : sans les fichiers `data/raw/kev` et `data/raw/attack` (jamais dans Git), l'agent ne
  renvoie que « aucun acteur connu » : télécharger les deux fichiers pour la démo.
* Mémoire des runs : `MemorySaver`, en mémoire du processus. Un redémarrage de l'API perd les alertes en attente.

# Interfaces des agents SOC

Contrat entre les agents (Chayma) et les autres modules. Version Python : `src/cybersoc/agents/schemas.py`.
Tout changement de format se discute avec l'équipe avant d'être appliqué.

## 1. Alerte normalisée (Sakina vers agents)

Format défini dans `docs/api.md` et `docs/kg_schema.md` (branches `feature/backend` et `feature/kg`, pas encore dans `main`).
Échantillon : `data/alerts_sample.json` (100 alertes, 3 jours de simulation). Les champs inconnus sont conservés.

```json
{
  "alert_id": "1794430113.2408712",
  "timestamp": "2026-11-11T20:48:33.136+0000",
  "severity": 5,
  "rule_id": "5760",
  "rule_desc": "sshd: authentication failed.",
  "hostname": "victime-ubuntu",
  "src_ip": "192.168.56.20",
  "dst_ip": "192.168.56.11",
  "user": "root",
  "mitre_technique": "T1110.001"
}
```

| Champ | Type | Obligatoire | Remarque |
|---|---|---|---|
| alert_id | string | oui | clé unique (comme dans le KG) |
| hostname | string | oui | une alerte sans `hostname` est ignorée par l'import KG |
| severity | entier 0 à 15 | non | niveau Wazuh, **différent** de la sévérité du triage |
| rule_id, rule_desc, timestamp | string | non | `rule_desc` finit par un point ; `timestamp` au format `...+0000` |
| src_ip, dst_ip, user | string ou null | non | `src_ip` = attaquant, `dst_ip` = machine ciblée |
| mitre_technique | string ou null | non | peut être une sous-technique (`T1110.001`) ; indice de la règle Wazuh, jamais donné au modèle de triage |

Adresses du laboratoire : manager Wazuh `192.168.56.10`, victime `192.168.56.11`, attaquant (Kali) `192.168.56.20`.
Ce sont des adresses privées : l'action `block_ip` doit donc les accepter (voir section 7).

## 2. API existante (Sakina)

| Route | Rôle |
|---|---|
| `POST /login` | jeton JWT (1 h) |
| `GET /health` | état de l'API |
| `GET /incidents` | liste des alertes (filtres : `category`, `severity`, `limit`) |
| `GET /incidents/{alert_id}/investigate` | alerte et événements liés (même machine ou même IP source) |

Pas encore de route pour lancer le workflow ni pour approuver une action. Proposition à discuter avec Sakina (semaine 5) :

| Route proposée | Rôle |
|---|---|
| `POST /incidents/{alert_id}/analyze` | lance `run_workflow(alert)` ; s'arrête à l'approbation et renvoie l'action proposée |
| `POST /incidents/{alert_id}/approval` | reçoit une `ApprovalDecision` (section 8) et reprend le workflow |

L'outil `get_related_alerts` de l'agent d'investigation reprendra la logique de `/investigate` (même machine, même IP source).
Note de sécurité : `docs/api.md` donne un identifiant par défaut (`admin / changeme123`) dans un dépôt public ; ne pas le réutiliser
hors du laboratoire, et lire le secret JWT depuis `.env`.

## 3. Alerte vers texte (entrée du modèle de triage)

`Alert.to_text()` produit une phrase libre. Pour l'exemple ci-dessus :
`Wazuh rule 5760 (level 5): sshd: authentication failed on host victime-ubuntu from 192.168.56.20 to 192.168.56.11 for user root.`

## 4. Triage (agent et modèle fine-tuné de Fati)

Le modèle a été entraîné avec le prompt exact de `alert_prompt` (`evaluation/evaluate.py`, version `v2-explanation`) :

```
Système : You are a cybersecurity SOC assistant. Follow the requested output format exactly.

Utilisateur :
Classify this security alert.
Alert: <texte de l'alerte>
Return ONLY a JSON object with these keys: "category" (one of ['brute_force', 'port_scan', 'sql_injection', 'phishing', 'ransomware', 'data_exfiltration', 'privilege_escalation', 'benign']), "severity" (one of ['low', 'medium', 'high', 'critical']), "mitre" (a MITRE ATT&CK technique ID such as T1110, or "none" if benign), "explanation" (one short sentence, at most 25 words, using only facts from the alert).
```

Points d'attention :

- Les listes sont écrites comme des **listes Python** (crochets, guillemets simples). Le prompt de l'agent doit être identique au caractère près ;
  un test de parité avec `evaluate.py` sera ajouté en semaine 2.
- Génération gloutonne (sans échantillonnage), 150 tokens maximum.
- La réponse peut contenir du texte autour du JSON : l'analyse suit `parse_alert` (extraction du premier objet JSON,
  repli sur des mots-clés, identifiant MITRE extrait par expression régulière, `none` par défaut).

Sortie attendue :

```json
{"category": "brute_force", "severity": "high", "mitre": "T1110", "explanation": "Repeated failed SSH logins from one IP."}
```

- `category` parmi : brute_force, port_scan, sql_injection, phishing, ransomware, data_exfiltration, privilege_escalation, benign.
- `severity` parmi : low, medium, high, critical (convention du jeu `alerts_cyber.jsonl`).
- `mitre` : identifiant ATT&CK (sous-technique possible) ou `none`. À vérifier avec `TriageResult.mitre_is_valid()` avant toute utilisation.
- L'agent ajoute `alert_id` pour obtenir un `TriageResult`.

## 5. Passages récupérés (RAG, KG, Threat Intel vers agents)

Le RAG de Maroua renvoie des `Source` (`index, chunk_id, source_id, title, source_type, score, snippet`).
Les agents les convertissent avec `Evidence.from_rag_source()` :

| `Source` (Maroua) | `Evidence` (agents) |
|---|---|
| source_id | ref (identifiant ATT&CK, CVE, CWE) |
| title | title |
| snippet | text |
| score, source_type, chunk_id | score, source_type, chunk_id |
| (implicite) | origin = `vector` |

Les faits du graphe auront `origin = "graph"` (balises `[V1]` pour les vecteurs et `[K1]` pour le graphe, prévues par Maroua).

## 6. Interface du modèle

Les agents utilisent le protocole `LLM` de `cybersoc.rag.pipeline` : `name` et `generate(messages, *, max_new_tokens) -> str`.
La classe `HFModel` de `evaluate.py` a une autre signature (`generate(system, user, max_new_tokens)` renvoie `(texte, nb_tokens, latence)`) :
c'est un outil de benchmark, les agents ne l'utilisent pas. Un client HTTP vers le modèle de Fati (vLLM sur Colab ou Kaggle, semaine 7)
implémentera `LLM` ; d'ici là, un `LLM` simulé qui renvoie le JSON de la section 4.

## 7. Requêtes KG proposées (à valider avec Karima)

État de la branche `feature/kg` : scripts d'import (`import_alerts.py`, `import_cve_cwe.py`, `import_attack.py`, `check_graph.py`),
mais pas encore de module de requêtes ni de Graph-RAG. Requêtes paramétrées, en lecture seule, écrites d'après `docs/kg_schema.md` :

```cypher
// alertes liées par une même IP
MATCH (a:Alert {alert_id:$id})-[:INVOLVES]->(ip:IP)<-[:INVOLVES]-(o:Alert)
WHERE o.alert_id <> $id
RETURN o.alert_id, o.rule_desc, o.timestamp ORDER BY o.timestamp DESC LIMIT 20

// technique et tactique de l'alerte
MATCH (a:Alert {alert_id:$id})-[:MAPPED_TO]->(t:Technique)-[:PART_OF]->(c:Tactic)
RETURN t.attack_id, t.name, c.name

// groupes d'attaquants qui utilisent la technique
MATCH (g:IntrusionSet)-[:USES]->(t:Technique {attack_id:$tid}) RETURN g.name LIMIT 10

// vulnérabilités de l'hôte
MATCH (a:Alert {alert_id:$id})-[:TRIGGERED_ON]->(h:Host)-[:HAS_VULNERABILITY]->(v:Vulnerability)
RETURN v.cve_id, v.cvss
```

Attention aux identifiants renommés : l'import remplace certains anciens identifiants Wazuh (`TECH_ALIASES`, par exemple
`T1562.001` vers `T1685`). Pour `$tid`, utiliser le `attack_id` renvoyé par la deuxième requête, **pas** `mitre_technique` de l'alerte.

## 8. Action de réponse (agent de réponse vers approbation puis bac à sable)

```json
{"alert_id": "1794430113.2408712", "action_type": "block_ip", "target": "192.168.56.20",
 "reason": "Repeated failed SSH logins from this address", "risk_level": "medium",
 "requires_approval": true, "dry_run": true}
```

- `action_type` parmi : block_ip, isolate_host, disable_user, create_ticket, collect_logs (liste autorisée).
- `block_ip` : adresse IP valide ; bouclage, non spécifiée, multicast, lien local et réservée refusées.
  Les adresses privées sont **acceptées** : l'attaquant du laboratoire est en `192.168.56.20`.
- Autres actions : nom sûr (lettres, chiffres, `.`, `_`, `@`, `-`, 64 caractères maximum).
- `check_policy()` ajoute les règles métier (cibles protégées, par exemple le manager Wazuh `192.168.56.10`).
  Prévu en semaine 6 : refuser de bloquer la machine ciblée (`dst_ip`) et exiger que la cible de `block_ip` soit le `src_ip` de l'alerte.
- `requires_approval` ne peut pas être `false`.

## 9. Approbation (dashboard et API vers workflow)

```json
{"alert_id": "1794430113.2408712", "decision": "approved", "approver": "analyst1", "comment": "OK"}
```

`decision` : `approved` ou `rejected`.

## 10. Audit

Chaque étape produit un `AgentOutput` : `agent_name, input, output, tool_calls, model, latency_ms, timestamp`.
Ce format est proche de `RagAnswer` (modèle et latence) pour que Maroua puisse envoyer les traces à MLflow.

## 11. Point d'entrée

```python
run_workflow(alert: dict) -> SOCState      # sera fourni par cybersoc.agents.graph (semaine 5)
```

# Interfaces des agents SOC

Contrat entre les agents (Chayma) et les autres modules. Version Python : `src/cybersoc/agents/schemas.py`.
Tout changement de format se discute avec l'équipe avant d'être appliqué.

## 1. Alerte normalisée (Sakina vers agents)

Format défini dans `docs/kg_schema.md` (section « Format des alertes normalisées »). Les champs inconnus sont conservés.

```json
{
  "alert_id": "wz-000123",
  "timestamp": "2026-11-11T10:15:30Z",
  "severity": 5,
  "rule_id": "5760",
  "rule_desc": "sshd: authentication failed",
  "hostname": "victime-ubuntu",
  "src_ip": "192.168.56.20",
  "dst_ip": null,
  "user": "root",
  "mitre_technique": "T1110"
}
```

| Champ | Type | Obligatoire | Remarque |
|---|---|---|---|
| alert_id | string | oui | clé unique (comme dans le KG) |
| hostname | string | oui | une alerte sans `hostname` est ignorée par l'import KG |
| severity | entier 0 à 15 | non | niveau Wazuh, **différent** de la sévérité du triage |
| rule_id, rule_desc, timestamp | string | non | `rule_id` entier accepté (converti en string) |
| src_ip, dst_ip, user | string ou null | non | |
| mitre_technique | string ou null | non | indice de la règle Wazuh, jamais donné au modèle de triage |

## 2. Alerte vers texte (entrée du modèle de triage)

`Alert.to_text()` produit une phrase libre, par exemple : `Wazuh rule 5760 (level 5): sshd: authentication failed on host
victime-ubuntu from 192.168.56.20 for user root.` Le modèle de Fati a été entraîné sur du texte libre, des journaux et des règles
SIEM. En semaine 2, ce texte sera inséré dans le prompt exact de `alert_prompt` (`evaluation/evaluate.py`).

## 3. Triage (agent et modèle fine-tuné de Fati)

Sortie JSON du modèle (voir `evaluation/README.md`) :

```json
{"category": "brute_force", "severity": "high", "mitre": "T1110", "explanation": "Repeated failed SSH logins from one IP."}
```

- `category` parmi : brute_force, port_scan, sql_injection, phishing, ransomware, data_exfiltration, privilege_escalation, benign.
- `severity` parmi : low, medium, high, critical (convention du jeu `alerts_cyber.jsonl`).
- `mitre` : identifiant ATT&CK ou `none`. À vérifier avec `TriageResult.mitre_is_valid()` avant toute utilisation.
- L'agent ajoute `alert_id` pour obtenir un `TriageResult`.

## 4. Passages récupérés (RAG, KG, Threat Intel vers agents)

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

## 5. Interface du modèle

Les agents utilisent le protocole `LLM` de `cybersoc.rag.pipeline` : `name` et `generate(messages, *, max_new_tokens) -> str`.
Un client HTTP vers le modèle de Fati (Colab ou Kaggle avec vLLM, semaine 7) l'implémentera ; d'ici là, un `LLM` simulé.

## 6. Requêtes KG proposées (à valider avec Karima)

Requêtes paramétrées, en lecture seule, écrites d'après `docs/kg_schema.md` :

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

## 7. Action de réponse (agent de réponse vers approbation puis bac à sable)

```json
{"alert_id": "wz-000123", "action_type": "block_ip", "target": "185.220.101.5",
 "reason": "40 failed SSH logins in 2 minutes", "risk_level": "medium",
 "requires_approval": true, "dry_run": true}
```

- `action_type` parmi : block_ip, isolate_host, disable_user, create_ticket, collect_logs (liste autorisée).
- `block_ip` : adresse IP valide ; bouclage, non spécifiée, multicast, lien local et réservée refusées.
  Les adresses privées sont **acceptées** : le laboratoire Wazuh et les données de test en utilisent.
- Autres actions : nom sûr (lettres, chiffres, `.`, `_`, `@`, `-`, 64 caractères maximum).
- `check_policy()` ajoute les règles métier (cibles protégées, par exemple le manager Wazuh `192.168.56.10`).
- `requires_approval` ne peut pas être `false`.

## 8. Approbation (dashboard et API vers workflow)

```json
{"alert_id": "wz-000123", "decision": "approved", "approver": "analyst1", "comment": "OK"}
```

`decision` : `approved` ou `rejected`.

## 9. Audit

Chaque étape produit un `AgentOutput` : `agent_name, input, output, tool_calls, model, latency_ms, timestamp`.
Ce format est proche de `RagAnswer` (modèle et latence) pour que Maroua puisse envoyer les traces à MLflow.

## 10. Point d'entrée

```python
run_workflow(alert: dict) -> SOCState      # sera fourni par cybersoc.agents.graph (semaine 5)
```

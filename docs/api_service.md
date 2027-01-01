# API — contrat figé pour le dashboard

**Version du contrat : 0.2.0** (`/health.api_version`). Ce document est la
référence pour les types TypeScript. Toute évolution incompatible passe par une
version mineure et une note ici — pas par un changement silencieux.

## 1. Lancer le service

```powershell
# PowerShell — API sur le port 8001
cd "D:\PROJET SOC"
$env:CYBERSOC_API_TOKEN = "demo-token"        # jeton de la démo
.\.venv\Scripts\python.exe scripts\serve_api.py --port 8001
```

En bash :

```bash
export CYBERSOC_API_TOKEN="demo-token"
python scripts/serve_api.py --port 8001
```

Sorties attendues au démarrage :

```
retrieval : bm25
docs      : http://127.0.0.1:8001/docs
```

- `--vector` bascule sur l'index Chroma (plus lent au démarrage, même contrat).
- Sans `CYBERSOC_API_TOKEN`, l'API démarre **ouverte** et affiche un
  avertissement ; `/health.auth` vaut alors `open`.

## 2. Authentification

Toutes les routes sauf `/health` exigent l'en-tête :

```
Authorization: Bearer demo-token
```

Le jeton se transmet de trois façons, au choix :

| Contexte | Comment |
|---|---|
| Dashboard (navigateur) | champ « jeton » de l'en-tête, stocké en `localStorage` |
| `curl` / PowerShell | `-Headers @{ Authorization = "Bearer demo-token" }` |
| Script Python | `httpx.get(url, headers={"Authorization": f"Bearer {TOKEN}"})` |

Réponses d'erreur d'authentification : `401` avec
`{"detail": "missing bearer token"}` ou `{"detail": "invalid token"}`.

### Trois modes (v0.3, semaine 7) — `GET /health` indique lequel est actif

| `auth` | Variable | Qui est l'approbateur ? |
|---|---|---|
| `users` | `CYBERSOC_API_USERS="jeton1:analyste1,jeton2:analyste2"` | **La personne du jeton.** Le corps de la requête ne décide pas. |
| `token` | `CYBERSOC_API_TOKEN` (jeton partagé) | Celui que l'appelant déclare (`approver_source: request_body`). Mode hérité. |
| `open` | rien | Celui que l'appelant déclare. Portable de labo uniquement. |

Pourquoi : avec un jeton partagé, n'importe qui peut écrire `"approver": "admin"` et la piste d'audit
ment. En mode `users`, l'identité vient du jeton ; envoyer le nom d'un autre → `403`.
Générer des jetons longs et aléatoires, ne jamais les écrire dans Git (`.env` est ignoré).

## 3. Objet `AlertRun` — la réponse de `POST /alerts`, `GET /alerts/{id}`

Exemple **réel** (alerte `lab-5760`, tronqué à 3 passages sur 5) :

```json
{
  "thread_id": "lab-5760",
  "status": "awaiting_approval",
  "mode": "stub",
  "alert_id": "lab-5760",
  "triage": {
    "alert_id": "lab-5760",
    "category": "brute_force",
    "severity": "medium",
    "mitre": "T1110",
    "explanation": "Matched the keyword 'authentication failed' in the alert."
  },
  "explanation": "Matched the keyword 'authentication failed' in the alert. · Sources : [1] T1110, [2] T1558.003, [3] T1557.001",
  "knowledge": [
    {
      "index": 1,
      "ref": "T1110",
      "title": "Brute Force",
      "source_type": "attack",
      "score": 19.302,
      "chunk_id": "attack-T1110::0000",
      "snippet": "Brute Force (T1110) — ATT&CK technique Tactics: credential access ..."
    }
  ],
  "risk": {
    "alert_id": "lab-5760",
    "score": 45,
    "level": "medium",
    "justification": "triage severity medium (+30); asset criticality medium (+5); Wazuh level 10 (+10) = 45.",
    "signals": []
  },
  "proposed_action": {
    "alert_id": "lab-5760",
    "action_type": "block_ip",
    "target": "192.168.56.20",
    "reason": "brute force from a single source",
    "risk_level": "medium",
    "requires_approval": true,
    "dry_run": true
  },
  "pending": { "...": "état d'interruption LangGraph, opaque pour l'UI" },
  "findings": ["Tool get_related_alerts unavailable: unknown alert_id lab-5760."],
  "execution_result": null,
  "approval": null,
  "audit": [ { "step": "triage", "...": "..." } ]
}
```

### Champs

| Champ | Type | Null ? | Sens |
|---|---|---|---|
| `thread_id` | `string` | non | Identifiant du run = `alert_id` à la création |
| `status` | `"awaiting_approval" \| "completed" \| "failed"` | non | À comparer tel quel pour afficher le badge |
| `mode` | `"stub" \| "model"` | non | Voir §4 : à afficher honnêtement |
| `alert_id` | `string` | non | Identifiant de l'alerte source |
| `triage` | `Triage` | oui | `null` si l'alerte n'a pas été classée |
| `explanation` | `string` | oui | Résumé + citations, voir §5 |
| `knowledge` | `KnowledgeItem[]` | non (peut être `[]`) | Passages cités, voir §6 |
| `risk` | `Risk` | oui | `{alert_id, score: 0-100, level, justification, signals[]}` |
| `proposed_action` | `ResponseAction` | oui | `{alert_id?, action_type, target, reason, risk_level, requires_approval: true, dry_run}` |
| `pending` | `object \| null` | oui | Payload d'interruption ; ne pas interpréter |
| `findings` | `string[]` | non | Constats texte de la boucle d'investigation (outil indisponible, corrélation, etc.) |
| `execution_result` | `object \| null` | oui | Présent après exécution (`executed: boolean`) |
| `approval` | `"approved" \| "rejected" \| null` | oui | Décision humaine enregistrée |
| `audit` | `object[]` | non | Journal chaîné ; afficher tel quel en JSON |

`Triage` : `{alert_id: string, category: string, severity: string,
mitre: string | null, explanation?: string | null}`.

## 4. `mode` — ne jamais mentir dans l'interface

| Valeur | Signification | Ce que l'UI doit afficher |
|---|---|---|
| `stub` | classeur déterministe par mots-clés, **aucun poids de modèle** | « modèle factice — démo » |
| `model` | SLM réel (Qwen) chargé | « Qwen2.5 » (ou le nom de `/health.model`) |

La valeur est disponible **par run** (`run.mode`) et **globalement**
(`/health.mode`). Elle change sans redémarrage de l'UI : rafraîchir la file
suffit.

## 5. `explanation` — composé, jamais généré

Format : `"<phrase du triage> · Sources : [1] T1110, [2] T1558.003, [3] T1557.001"`.

- La phrase vient du classifieur (`triage.explanation`).
- Les marqueurs `[n]` renvoient à `knowledge[n-1].index` — **même numérotation**,
  donc un clic sur `[2]` peut surligner `knowledge` d'index 2.
- Pas de préfixes `[V…]` / `[K…]` : il n'existe qu'un seul pool de passages cités.
  Les apports du graphe arrivent dans `findings` (structurés), pas sous forme de
  texte citable. Le jour où l'agent KG produira des passages textuels, ils
  recevront `source_type: "graph"` et resteront dans `knowledge` — le contrat ne
  changera pas.

Si `knowledge` est vide (refus ou base indisponible), `explanation` ne contient
que la phrase du triage, ou vaut `null`.

## 6. `knowledge[]` — le passage cité

| Champ | Type | Sens |
|---|---|---|
| `index` | `number` | Rang 1-based, identique au marqueur `[n]` |
| `ref` | `string` | `T1110`, `CVE-2021-44228`, `CWE-89`… |
| `title` | `string` | Nom lisible |
| `source_type` | `"attack" \| "cwe" \| "kev" \| "cti" \| "graph"` | Provenance |
| `score` | `number \| null` | BM25 (non borné) ou cosinus (0-1) : **ne pas afficher comme un pourcentage** |
| `chunk_id` | `string \| null` | Identifiant stable du fragment |
| `snippet` | `string` | 400 premiers caractères du passage |

## 7. Décider

```http
POST /alerts/{thread_id}/decision
Authorization: Bearer demo-token
Content-Type: application/json

{ "decision": "approved", "approver": "analyste", "comment": "blocage confirmé" }
```

- `decision` : `"approved"` ou `"rejected"` (autre valeur → `422`).
- `approver` : 1 à 64 caractères. **Obligatoire en modes `token` et `open`.** En mode `users`, il est
  optionnel : omis ou égal à l'utilisateur authentifié, sinon `403`. Le dashboard doit donc cesser
  d'envoyer un nom libre (voir `docs/week7_integration_experience.md` §5).
- `comment` : 300 caractères maximum, optionnel.
- Réponse : l'`AlertRun` complet, `status` passé à `completed`.

### Annuler : `POST /alerts/{thread_id}/undo`

```http
POST /alerts/{thread_id}/undo
Authorization: Bearer <jeton>
{ "reason": "faux positif" }
```

Annule une action **appliquée et réversible** (bac à sable). Exige un utilisateur nommé : en mode `token`
ou `open` → `403`. L'annulation est inscrite dans l'audit (`agent_name: "undo"`, `actor`) et dans le journal
d'actions chaîné par hachage. Réponse : l'`AlertRun` + `undo_record_id`.
`409` si rien n'a été exécuté, si l'action n'est pas réversible ou si elle est déjà annulée ; `403` si
l'utilisateur n'est pas dans `CYBERSOC_APPROVERS` ; `404` si le `thread_id` est inconnu.

## 8. Autres routes

| Route | Réponse |
|---|---|
| `GET /health` | `{status, api_version, mode, model, knowledge_backend, auth, approver_source, components, warnings, alerts_tracked, checked_at}` — `warnings` liste chaque module remplacé par un mock |
| `GET /alerts` | `AlertRun[]`, plus récent d'abord |
| `GET /knowledge/search?q=…&top_k=1..10` | `KnowledgeItem[]` (mêmes champs que §6) |

## 9. Erreurs

| Code | Cas | Corps |
|---|---|---|
| `401` | jeton absent ou faux | `{"detail": "invalid token"}` |
| `403` | approbateur ≠ utilisateur authentifié ; annulation anonyme ou non autorisée | `{"detail": "approver must match the authenticated user"}` |
| `404` | `thread_id` inconnu | `{"detail": "unknown thread_id"}` |
| `409` | décision sur un run déjà terminé ; annulation impossible | `{"detail": "workflow is completed"}` |
| `422` | corps invalide (champ manquant, valeur hors liste) | erreur pydantic standard |

## 10. Types TypeScript prêts à copier

```ts
export type RunMode = "stub" | "model";

export interface Triage {
  alert_id: string;
  category: string;
  severity: string;
  mitre: string | null;
  explanation?: string | null;
}

export interface KnowledgeItem {
  index: number;
  ref: string;
  title: string;
  source_type: "attack" | "cwe" | "kev" | "cti" | "graph" | string;
  score: number | null;
  chunk_id: string | null;
  snippet: string;
}

export interface Risk {
  alert_id: string;
  score: number;            // 0-100
  level: "low" | "medium" | "high";
  justification: string;
  signals: string[];
}

export type ActionType =
  | "block_ip" | "isolate_host" | "disable_user" | "create_ticket" | "collect_logs";

export interface ResponseAction {
  alert_id?: string | null;
  action_type: ActionType;
  target: string;
  reason: string;
  risk_level: "low" | "medium" | "high";
  requires_approval: true;   // le prototype n'exécute jamais sans accord
  dry_run: boolean;
}

export interface AlertRun {
  thread_id: string;
  status: "awaiting_approval" | "completed" | "failed";
  mode: RunMode;
  alert_id: string;
  triage: Triage | null;
  explanation: string | null;
  knowledge: KnowledgeItem[];
  risk: Risk | null;
  proposed_action: ResponseAction | null;
  pending: Record<string, unknown> | null;
  findings: string[];
  execution_result: Record<string, unknown> | null;
  approval: "approved" | "rejected" | null;
  audit: Array<Record<string, unknown>>;
}

export interface Health {
  status: string;
  api_version: string;
  mode: RunMode;
  model: string;
  knowledge_backend: "bm25" | "chroma" | string;
  auth: "token" | "open";
  alerts_tracked: number;
  checked_at: string;
}
```

## 11. Vérifier en trois commandes

```powershell
$h = @{ Authorization = "Bearer demo-token" }
Invoke-RestMethod -Uri "http://127.0.0.1:8001/health"

$body = @{ alert_id = "demo-1"; hostname = "victime-ubuntu"; rule_id = "5760"
           rule_desc = "sshd: authentication failed."; user = "root" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/alerts" `
  -Headers $h -ContentType "application/json" -Body $body

Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/alerts/demo-1/decision" `
  -Headers $h -ContentType "application/json" `
  -Body (@{ decision = "approved"; approver = "analyste" } | ConvertTo-Json)
```

## 12. Limites connues (à ne pas contourner côté UI)

- **Pas de pagination** : `GET /alerts` renvoie tout ; le service garde les runs
  **en mémoire**. Un redémarrage de l'API vide la file — l'historique durable
  n'existe pas encore.
- **Un seul processus** : pas de persistance partagée entre deux instances.
- `pending` est un détail interne de LangGraph : l'afficher en JSON brut, jamais
  le parser.
- Le score de `knowledge[]` n'est pas une probabilité : ne pas le rendre en
  pourcentage ni en jauge de confiance.

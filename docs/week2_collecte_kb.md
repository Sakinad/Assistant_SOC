# Semaine 2 — collecte, nettoyage et chunking de la base de connaissances

> Fichiers ajoutés uniquement : rien de ce qui existait n'a été modifié.
> Corpus et index restent hors Git (`data/` est ignoré).

## 1. Sources retenues

| Source | Contenu | Format | Taille téléchargée |
|---|---|---|---|
| **MITRE ATT&CK Enterprise** | Techniques, groupes, logiciels, campagnes | STIX 2.1 (JSON) | 55,3 Mo |
| **MITRE CWE** | Catalogue des faiblesses logicielles | XML (zip) | 2,1 Mo |
| **CISA KEV** | CVE réellement exploitées, action de remédiation | JSON | 1,9 Mo |
| Threat intel local | Rapports `.md` / `.txt` déposés dans `data/raw/cti/` | texte | — |

Choix à justifier en réunion :

- **KEV comme corpus CVE** plutôt que les flux NVD (plusieurs gigaoctets) : 1 808 CVE
  réellement exploitées, avec produit, éditeur, CWE associé et action de remédiation —
  exactement le sous-ensemble qu'un assistant SOC doit savoir traiter.
- **ATT&CK comme corpus CTI de départ** : les descriptions de groupes (intrusion sets)
  fournissent déjà des informations d'attaquants réels. Le connecteur `cti.py` est prêt à
  recevoir des rapports CTI dès que l'équipe aura choisi un flux (question ouverte S1).

## 2. Pipeline

```
scripts/collect_kb.py
  ├─ téléchargement + cache        data/raw/<source>/
  ├─ normalisation                 data/processed/documents.jsonl
  └─ chunking (800 / 120)          data/processed/chunks.jsonl
                                   results/week2_collection_stats.json
```

Le chunking réutilise `cybersoc.rag.chunking.chunks_from_records` (décision S1) : découpage
paragraphe → phrase → découpe dure, identifiants déterministes `<doc_id>::0000`, donc
ré-ingestion idempotente.

Chaque document normalisé porte les métadonnées utilisées ensuite par les filtres :

| Champ | Exemple |
|---|---|
| `source_type` | `mitre_attack`, `cwe`, `cve`, `cti` |
| `source_id` | `T1059.001`, `CWE-79`, `CVE-2021-44228` |
| `name` | `Command and Scripting Interpreter: PowerShell` |
| `attack_object_type` | `technique`, `group`, `malware`, `tool`, `campaign` |
| `tactics`, `platforms`, `cwes`, `vendor`, `product` | selon la source |

## 3. Résultat mesuré

| Source | Documents | Chunks | Caractères |
|---|---:|---:|---:|
| ATT&CK | 1 783 | 3 205 | 1 569 332 |
| CWE | 984 | 1 911 | 953 517 |
| KEV (CVE) | 1 808 | 2 032 | 975 039 |
| CTI local | 0 | 0 | 0 (aucun rapport déposé) |
| **Total** | **4 575** | **7 148** | **3 776 571** |

Reproductible en une commande (`python scripts/collect_kb.py`), ~1 min avec le cache.

## 4. Jeu de test cyber (contribution à l'évaluation)

`scripts/make_eval_seed.py` génère `results/week2_eval_seed.jsonl` :

- **40 items de retrieval** (15 ATT&CK, 16 CVE, 9 CWE) — note d'analyste extraite du corps du
  document **sans le titre ni l'identifiant**, la source attendue servant de vérité terrain.
  L'échantillonnage est proportionnel aux sources et déterministe (pas de RNG), donc
  reproductible.
- **5 items de classification** issus des alertes réellement générées par Wazuh en S1
  (`wazuh/attack-log.md`) : règle, niveau, technique ATT&CK, et sévérité dérivée du niveau
  Wazuh (0–3 faible, 4–6 moyen, 7–9 élevé, 10–15 critique).

L'équipe modèles reste propriétaire de la formulation finale et du script de scoring (accuracy, F1,
latence) ; ce fichier est un jeu de départ exploitable immédiatement.

## 5. Limites assumées

1. Le corpus CVE ne couvre que le catalogue KEV, pas l'intégralité de NVD.
2. Aucun rapport CTI externe n'est encore intégré (connecteur prêt, flux non choisi).
3. Le corpus et les index ne sont pas versionnés : ils se reconstruisent par script.

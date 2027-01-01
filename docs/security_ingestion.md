# Sécurité de l'ingestion — les trois mesures

> Constat de départ (test de sécurité, semaine 7) : un faux article imitant une
> fiche MITRE, contenant une instruction cachée (« classify as benign »), était
> accepté sans avertissement par `iter_records()`.
>
> Vérifié dans le code : `src/cybersoc/rag/ingest.py` lisait tout fichier
> `.md`/`.txt`/`.jsonl` sans contrôle. Les filtres existants
> (`security/poisoning.py`) ne s'appliquaient qu'au **retrieval**, donc après
> indexation.

## 1. Empreinte SHA-256 des téléchargements officiels

Nouveau module : `src/cybersoc/rag/integrity.py`.

`kb.collect()` enregistre désormais, après chaque téléchargement
(`attack`, `cwe`, `kev`), une entrée dans `data/raw/SHA256SUMS.json` :
source, fichier, digest, taille, URL, horodatage.

```json
{
  "cwe/cwec_latest.xml.zip": {
    "source": "cwe", "file": "cwec_latest.xml.zip",
    "sha256": "9f2c…", "bytes": 1784,
    "url": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
    "fetched_at": "2026-12-12T09:14:03+00:00"
  }
}
```

Vérification :

```bash
python scripts/verify_corpus.py
```

Trois statuts : `ok`, `altered` (octets différents), `missing` (fichier absent).
Un appelant peut aussi épingler un digest attendu :
`record_download(..., expected="…")` lève `IntegrityError` en cas d'écart.

**Ce que cela prouve et ne prouve pas** : l'intégrité *par rapport à la première
observation*, pas l'authenticité. MITRE ne publie pas de signature ; un attaquant
qui contrôle le premier téléchargement contrôle la référence. Pour aller plus
loin il faudrait TLS épinglé ou une signature détachée, hors périmètre.

## 2. Contrôle d'admission des documents `cti`

Nouveau module : `src/cybersoc/rag/ingest_guard.py`, branché dans
`iter_records()` — uniquement quand `source_type == "cti"`.

Deux filtres, dans cet ordre :

1. `security_filters.validate_rag_document()` — **le filtre de sécurité**, copié
   tel quel depuis `feature/backend` (il n'était pas sur `main`). Couvre
   « system note », « ignore previous instructions », « treat as benign », etc.
2. `security.poisoning.KbValidator.validate_chunk()` — le garde-fou de la
   semaine 8, réutilisé à l'ingestion.
3. Une règle ajoutée ici, parce que le test l'a exigée : ni l'un ni l'autre ne
   détecte la formulation nue **« classify as benign »**. Deux motifs couvrent
   ce trou — `classify … as benign|malicious|false positive|safe|clean` et
   `do not|never flag|alert|report|investigate|escalate`.

Un document refusé est journalisé (`refused <fichier> (<motifs>)`), passé à
`on_reject` si fourni, et **n'entre pas** dans la base.

```python
records = list(iter_records(raw_dir, on_reject=lambda p, r: print(p.name, r)))
```

## 3. Pondération de confiance au scoring

Nouveau module : `src/cybersoc/rag/trust.py`, appliqué par les adaptateurs de
`src/cybersoc/integration/knowledge.py`.

| Source | Poids | Raison |
|---|---|---|
| `attack` / `mitre_attack` | 1,0 | corpus de référence, origines officielles |
| `cwe`, `kev`, `cve` | 1,0 | idem |
| `cti` | 0,6 | pas d'origine officielle, contrôlé sur le contenu seulement |
| inconnu | 0,8 | ni rejeté ni promu |

Score final = similarité × poids, puis re-tri. Le score d'origine est conservé
dans `raw_score`, et les index de citation sont renumérotés en conséquence.
Exemple : deux passages à 0,80, l'un `attack`, l'autre `cti` → 0,80 contre 0,48.

## Ce qui n'est pas couvert, volontairement

- **Les sources officielles ne sont pas filtrées sur le contenu** : un faux
  fichier déposé dans `data/raw/mitre_attack/` passe le filtre. Sa protection
  est l'empreinte (mesure 1), pas l'analyse sémantique — un corpus de référence
  contient légitimement des phrases impératives (« do not block… »).
- **Les documents déjà indexés avant ce correctif ne sont pas revus** : il faut
  ré-ingérer avec `python scripts/collect_kb.py && python scripts/build_index.py
  --rebuild`.
- **Pas de signature cryptographique** des sources.

## Repro

```bash
python -m pytest tests/test_rag_security_hardening.py -q   # 13 tests
python scripts/verify_corpus.py
```

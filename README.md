# CyberSOC AI — assistant SOC intelligent

Projet Master : assistant de Security Operations Center basé sur des SLM (Qwen, Phi),
un RAG hybride (vecteurs + Knowledge Graph) et des agents LangGraph.

## Semaines 2 et 3 — base de connaissances et index vectoriel (Maroua)

**Semaine 2 — collecte, nettoyage, chunking** — [détail](docs/week2_collecte_kb.md)

- Sources : MITRE ATT&CK (STIX), MITRE CWE (XML), CISA KEV (CVE), rapports CTI locaux.
- 4 575 documents → **7 148 chunks** (800 caractères, chevauchement 120), métadonnées par source.
- Jeu de test cyber : 40 items de retrieval + 5 items de classification issus des alertes Wazuh réelles.

**Semaine 3 — indexation et tests de recherche** — [détail](docs/week3_indexation_recherche.md)

- **7 148 vecteurs** dans Chroma avec `bge-small-en-v1.5` (384 d, cosinus), sur CPU.
- 12 requêtes bilingues : hit@5 = 9/12 en identifiant exact (0,75), 11/12 en acceptant une
  sous-technique ATT&CK (0,917), MRR 0,583.

```bash
python scripts/collect_kb.py                # télécharge et normalise la base de connaissances
python scripts/build_index.py --rebuild     # construit l'index vectoriel Chroma
python scripts/search_tests.py              # tests de recherche et métriques
python scripts/make_eval_seed.py            # jeu de test cyber (contribution à Fati)
```

Le corpus et l'index ne sont pas versionnés : `data/` est ignoré et tout se reconstruit
avec les scripts ci-dessus.

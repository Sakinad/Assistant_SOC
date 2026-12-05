# Rapport de monitoring — RAG CyberSOC

Généré le : 2026-12-05T00:01:29+00:00
Source : `sqlite:///mlruns/mlflow.db / cybersoc-rag-eval`

## Dernier run par configuration

| Configuration | Exactitude | Refus | Latence | Run |
|---|---|---|---|---|
| graph | 80 % | 1 | 1424 ms | `4f6c65a5` |
| hybrid | 80 % | 0 | 2011 ms | `e2fb006d` |
| no_rag | 60 % | 1 | 8140 ms | `7114f028` |
| vector | 40 % | 2 | 3248 ms | `17ddb2cb` |

## Garde-fous

| Configuration | Contrôle | État | Détail |
|---|---|---|---|
| graph | exactitude minimale | OK | 80% (plancher 40%) |
| graph | latence maximale | OK | 1424 ms (plafond 10000 ms) |
| graph | refus hors sujet | OK | refuse |
| hybrid | exactitude minimale | OK | 80% (plancher 40%) |
| hybrid | latence maximale | OK | 2011 ms (plafond 10000 ms) |
| hybrid | refus hors sujet | OK | refuse |
| no_rag | exactitude minimale | OK | 60% (plancher 40%) |
| no_rag | latence maximale | OK | 8140 ms (plafond 10000 ms) |
| no_rag | refus hors sujet | OK | refuse |
| vector | exactitude minimale | OK | 40% (plancher 40%) |
| vector | latence maximale | OK | 3248 ms (plafond 10000 ms) |
| vector | refus hors sujet | OK | refuse |

**12/12 contrôles passent.**


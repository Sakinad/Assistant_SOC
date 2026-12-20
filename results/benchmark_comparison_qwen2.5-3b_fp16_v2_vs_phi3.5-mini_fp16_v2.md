# Benchmark Qwen/Qwen2.5-3B-Instruct vs microsoft/Phi-3.5-mini-instruct

Précision : FP16, décodage déterministe, prompt `v2-explanation`, GPU Tesla T4. Les intervalles [min-max] sont des intervalles de confiance à 95 % (Wilson). La dernière colonne est la différence B - A en points de pourcentage.

## QCM de culture cyber

| Métrique | A : Qwen/Qwen2.5-3B-Instruct | B : microsoft/Phi-3.5-mini-instruct | B - A |
|---|---|---|---|
| Accuracy | 86.7 % [70-95] | 83.3 % [66-93] | -3.4 pt |
| Réponses non interprétées | 0 | 0 |  |
| Latence moyenne (s) | 0.105 | 0.244 |  |

## Classification d'alertes : alerts_cyber (40 alertes)

| Métrique | A : Qwen/Qwen2.5-3B-Instruct | B : microsoft/Phi-3.5-mini-instruct | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 90.0 % [77-96] | 87.5 % [74-94] | -2.5 pt |
| Macro-F1 de la catégorie | 0.912 | 0.876 |  |
| Accuracy de la sévérité | 55.0 % | 60.0 % | +5.0 pt |
| Accuracy de la technique MITRE | 22.5 % | 32.5 % | +10.0 pt |
| Format de sortie invalide | 2.5 % | 0.0 % |  |
| Technique MITRE inexistante | 15.0 % | 25.0 % | +10.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 15.0 % | 25.0 % | +10.0 pt |
| Latence moyenne / p95 (s) | 2.73 / 3.276 | 4.005 / 6.713 |  |
| Tokens/s (requête unique) | 18.6 | 21.9 |  |

## Classification d'alertes : alerts_soc_logs (40 alertes)

| Métrique | A : Qwen/Qwen2.5-3B-Instruct | B : microsoft/Phi-3.5-mini-instruct | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 77.5 % [62-88] | 85.0 % [71-93] | +7.5 pt |
| Macro-F1 de la catégorie | 0.732 | 0.808 |  |
| Accuracy de la sévérité | 35.0 % | 27.5 % | -7.5 pt |
| Accuracy de la technique MITRE | 22.5 % | 35.0 % | +12.5 pt |
| Format de sortie invalide | 2.5 % | 0.0 % |  |
| Technique MITRE inexistante | 5.0 % | 17.5 % | +12.5 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 5.0 % | 17.5 % | +12.5 pt |
| Latence moyenne / p95 (s) | 2.767 / 3.412 | 3.546 / 6.424 |  |
| Tokens/s (requête unique) | 18.7 | 22.0 |  |

## Mémoire et débit

| Métrique | A : Qwen/Qwen2.5-3B-Instruct | B : microsoft/Phi-3.5-mini-instruct | B - A |
|---|---|---|---|
| Temps de chargement (s) | 40.0 | 38.4 |  |
| VRAM après chargement (Go) | 5.75 | 7.12 |  |
| VRAM pic, requête unique (Go) | 5.78 | 7.27 |  |

## Écarts statistiquement significatifs ?

Test exact de McNemar sur les exemples réussis par un seul des deux (QCM : bonne lettre ; alertes : bonne catégorie, bonne sévérité, bonne technique MITRE).

| Jeu de test | Critère | Réussis par A seulement | Réussis par B seulement | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 3 | 2 | 1.000 |
| alerts_cyber | sévérité | 2 | 4 | 0.688 |
| alerts_cyber | technique MITRE | 3 | 7 | 0.344 |
| alerts_soc_logs | catégorie | 0 | 3 | 0.250 |
| alerts_soc_logs | sévérité | 4 | 1 | 0.375 |
| alerts_soc_logs | technique MITRE | 1 | 6 | 0.125 |
| qa_cyber | réponse | 3 | 2 | 1.000 |

Une p-value supérieure à 0,05 signifie que l'écart observé peut être dû au hasard (jeux de test de petite taille).

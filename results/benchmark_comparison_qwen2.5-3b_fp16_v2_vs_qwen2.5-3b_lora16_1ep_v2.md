# Benchmark Qwen/Qwen2.5-3B-Instruct : Base vs Fine-tuné (LoRA)

Précision : FP16 (A) / FP16 + adaptateur fusionné (B), décodage déterministe, prompt `v2-explanation`, GPU Tesla T4. Les intervalles [min-max] sont des intervalles de confiance à 95 % (Wilson). La dernière colonne est la différence B - A en points de pourcentage.

## QCM de culture cyber

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy | 86.7 % [70-95] | 86.7 % [70-95] | +0.0 pt |
| Réponses non interprétées | 0 | 0 |  |
| Latence moyenne (s) | 0.105 | 0.103 |  |

## Classification d'alertes : alerts_cyber (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 90.0 % [77-96] | 100.0 % [91-100] | +10.0 pt |
| Macro-F1 de la catégorie | 0.912 | 1.000 |  |
| Accuracy de la sévérité | 55.0 % | 80.0 % | +25.0 pt |
| Accuracy de la technique MITRE | 22.5 % | 100.0 % | +77.5 pt |
| Format de sortie invalide | 2.5 % | 0.0 % |  |
| Technique MITRE inexistante | 15.0 % | 0.0 % | -15.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 15.0 % | 0.0 % | -15.0 pt |
| Latence moyenne / p95 (s) | 2.73 / 3.276 | 3.19 / 3.892 |  |
| Tokens/s (requête unique) | 18.6 | 19.0 |  |

## Classification d'alertes : alerts_soc_logs (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 77.5 % [62-88] | 92.5 % [80-97] | +15.0 pt |
| Macro-F1 de la catégorie | 0.732 | 0.923 |  |
| Accuracy de la sévérité | 35.0 % | 27.5 % | -7.5 pt |
| Accuracy de la technique MITRE | 22.5 % | 85.0 % | +62.5 pt |
| Format de sortie invalide | 2.5 % | 0.0 % |  |
| Technique MITRE inexistante | 5.0 % | 0.0 % | -5.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 5.0 % | 0.0 % | -5.0 pt |
| Latence moyenne / p95 (s) | 2.767 / 3.412 | 2.897 / 3.604 |  |
| Tokens/s (requête unique) | 18.7 | 19.1 |  |

## Mémoire et débit

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Temps de chargement (s) | 40.0 | 40.2 |  |
| VRAM après chargement (Go) | 5.75 | 5.76 |  |
| VRAM pic, requête unique (Go) | 5.78 | 5.78 |  |

## Écarts statistiquement significatifs ?

Test exact de McNemar sur les exemples réussis par un seul des deux (QCM : bonne lettre ; alertes : bonne catégorie, bonne sévérité, bonne technique MITRE).

| Jeu de test | Critère | Réussis par A seulement | Réussis par B seulement | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 0 | 4 | 0.125 |
| alerts_cyber | sévérité | 1 | 11 | 0.006 |
| alerts_cyber | technique MITRE | 0 | 31 | 0.000 |
| alerts_soc_logs | catégorie | 0 | 6 | 0.031 |
| alerts_soc_logs | sévérité | 6 | 3 | 0.508 |
| alerts_soc_logs | technique MITRE | 0 | 25 | 0.000 |
| qa_cyber | réponse | 1 | 1 | 1.000 |

Une p-value supérieure à 0,05 signifie que l'écart observé peut être dû au hasard (jeux de test de petite taille).

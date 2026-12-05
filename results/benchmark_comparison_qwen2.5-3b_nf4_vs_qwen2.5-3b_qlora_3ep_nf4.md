# Benchmark Qwen/Qwen2.5-3B-Instruct : Base vs Fine-tuné (LoRA)

Précision : 4 bits NF4 (A) / 4 bits NF4 + adaptateur non fusionné (configuration d'entraînement) (B), décodage déterministe, prompt `v2-explanation`, GPU Tesla T4. Les intervalles [min-max] sont des intervalles de confiance à 95 % (Wilson). La dernière colonne est la différence B - A en points de pourcentage.

## QCM de culture cyber

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy | 80.0 % [63-90] | 76.7 % [59-88] | -3.3 pt |
| Réponses non interprétées | 0 | 0 |  |
| Latence moyenne (s) | 0.163 | 0.302 |  |

## Classification d'alertes : alerts_cyber (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 87.5 % [74-94] | 100.0 % [91-100] | +12.5 pt |
| Macro-F1 de la catégorie | 0.875 | 1.000 |  |
| Accuracy de la sévérité | 52.5 % | 82.5 % | +30.0 pt |
| Accuracy de la technique MITRE | 25.0 % | 100.0 % | +75.0 pt |
| Format de sortie invalide | 0.0 % | 0.0 % |  |
| Technique MITRE inexistante | 10.0 % | 0.0 % | -10.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 10.0 % | 0.0 % | -10.0 pt |
| Latence moyenne / p95 (s) | 3.366 / 4.242 | 8.017 / 9.798 |  |
| Tokens/s (requête unique) | 15.5 | 7.3 |  |

## Classification d'alertes : alerts_soc_logs (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 92.5 % [80-97] | 95.0 % [84-99] | +2.5 pt |
| Macro-F1 de la catégorie | 0.924 | 0.946 |  |
| Accuracy de la sévérité | 35.0 % | 22.5 % | -12.5 pt |
| Accuracy de la technique MITRE | 15.0 % | 85.0 % | +70.0 pt |
| Format de sortie invalide | 2.5 % | 0.0 % |  |
| Technique MITRE inexistante | 10.0 % | 0.0 % | -10.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 10.0 % | 0.0 % | -10.0 pt |
| Latence moyenne / p95 (s) | 3.574 / 4.242 | 7.008 / 7.948 |  |
| Tokens/s (requête unique) | 15.1 | 7.4 |  |

## Mémoire et débit

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Temps de chargement (s) | 19.1 | 22.0 |  |
| VRAM après chargement (Go) | 1.92 | 2.03 |  |
| VRAM pic, requête unique (Go) | 2.0 | 2.11 |  |

## Écarts statistiquement significatifs ?

Test exact de McNemar sur les exemples réussis par un seul des deux (QCM : bonne lettre ; alertes : bonne catégorie, bonne sévérité, bonne technique MITRE).

| Jeu de test | Critère | Réussis par A seulement | Réussis par B seulement | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 0 | 5 | 0.062 |
| alerts_cyber | sévérité | 2 | 14 | 0.004 |
| alerts_cyber | technique MITRE | 0 | 30 | 0.000 |
| alerts_soc_logs | catégorie | 0 | 1 | 1.000 |
| alerts_soc_logs | sévérité | 9 | 4 | 0.267 |
| alerts_soc_logs | technique MITRE | 0 | 28 | 0.000 |
| qa_cyber | réponse | 1 | 0 | 1.000 |

Une p-value supérieure à 0,05 signifie que l'écart observé peut être dû au hasard (jeux de test de petite taille).

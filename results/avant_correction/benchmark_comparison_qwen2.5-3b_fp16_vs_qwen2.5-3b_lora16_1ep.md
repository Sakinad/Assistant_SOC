# Benchmark Qwen/Qwen2.5-3B-Instruct : Base vs Fine-tuné (LoRA)

Précision : FP16 (A) / FP16 + adaptateur fusionné (B), décodage déterministe, prompt `v2-explanation`, GPU Tesla T4. Les intervalles [min-max] sont des intervalles de confiance à 95 % (Wilson). La dernière colonne est la différence B - A en points de pourcentage.

## QCM de culture cyber

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy | 86.7 % [70-95] | 86.7 % [70-95] | +0.0 pt |
| Réponses non interprétées | 0 | 0 |  |
| Latence moyenne (s) | 0.091 | 0.109 |  |

## Classification d'alertes : alerts_cyber (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 92.5 % [80-97] | 100.0 % [91-100] | +7.5 pt |
| Macro-F1 de la catégorie | 0.926 | 1.000 |  |
| Accuracy de la sévérité | 57.5 % | 80.0 % | +22.5 pt |
| Accuracy de la technique MITRE | 22.5 % | 100.0 % | +77.5 pt |
| Format de sortie invalide | 0.0 % | 0.0 % |  |
| Technique MITRE inexistante | 5.0 % | 0.0 % | -5.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 5.0 % | 0.0 % | -5.0 pt |
| Latence moyenne / p95 (s) | 2.226 / 2.914 | 3.27 / 3.9 |  |
| Tokens/s (requête unique) | 23.2 | 18.5 |  |

## Classification d'alertes : alerts_soc_logs (40 alertes)

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Accuracy de la catégorie | 92.5 % [80-97] | 95.0 % [84-99] | +2.5 pt |
| Macro-F1 de la catégorie | 0.914 | 0.946 |  |
| Accuracy de la sévérité | 32.5 % | 20.0 % | -12.5 pt |
| Accuracy de la technique MITRE | 25.0 % | 75.0 % | +50.0 pt |
| Format de sortie invalide | 0.0 % | 0.0 % |  |
| Technique MITRE inexistante | 10.0 % | 0.0 % | -10.0 pt |
| Entités inventées dans l'explication | 0.0 % | 0.0 % |  |
| **Taux d'hallucination (global)** | 10.0 % | 0.0 % | -10.0 pt |
| Latence moyenne / p95 (s) | 2.302 / 2.694 | 2.956 / 3.593 |  |
| Tokens/s (requête unique) | 23.3 | 18.4 |  |

## Mémoire et débit

| Métrique | A : Base | B : Fine-tuné (LoRA) | B - A |
|---|---|---|---|
| Temps de chargement (s) | 34.2 | 31.3 |  |
| VRAM après chargement (Go) | 5.75 | 5.76 |  |
| VRAM pic, requête unique (Go) | 5.78 | 5.78 |  |

## Écarts statistiquement significatifs ?

Test exact de McNemar sur les exemples réussis par un seul des deux (QCM : bonne lettre ; alertes : bonne catégorie, bonne sévérité, bonne technique MITRE).

| Jeu de test | Critère | Réussis par A seulement | Réussis par B seulement | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 0 | 3 | 0.250 |
| alerts_cyber | sévérité | 2 | 11 | 0.022 |
| alerts_cyber | technique MITRE | 0 | 31 | 0.000 |
| alerts_soc_logs | catégorie | 0 | 1 | 1.000 |
| alerts_soc_logs | sévérité | 8 | 3 | 0.227 |
| alerts_soc_logs | technique MITRE | 0 | 20 | 0.000 |
| qa_cyber | réponse | 1 | 1 | 1.000 |

Une p-value supérieure à 0,05 signifie que l'écart observé peut être dû au hasard (jeux de test de petite taille).

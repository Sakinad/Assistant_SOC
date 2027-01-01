# Résultats : modèles de langage compacts (SLM), fine-tuning, optimisation et serving

*Document généré par `evaluation/make_report.py` à partir des fichiers de `results/` : ne pas le modifier à la main, relancer le script.*

Partie « SLM et optimisation » du projet : comparaison de Qwen2.5-3B-Instruct et Phi-3.5-mini-Instruct, fine-tuning LoRA, quantification (FP16, INT8, INT4), KV cache et serving avec vLLM. GPU : Tesla T4 (Google Colab). Décodage déterministe.

## 1. Données

| Rôle | Jeu | Taille | Provenance |
|---|---|---|---|
| Test | `qa_cyber.jsonl` | 30 QCM | rédigé avec l'aide d'un assistant IA, puis relu |
| Test | `alerts_cyber.jsonl` | 40 alertes (8 catégories × 5) | rédigé avec l'aide d'un assistant IA, puis relu ; corrigé (réponse non visible dans le texte) |
| Test | `alerts_soc_logs.jsonl` | 40 alertes | fourni par l'équipe backend (flux réseau et journaux) ; corrigé |
| Choix du modèle | `alerts_val.jsonl` | 120 alertes | généré par script, formulations inédites |
| Entraînement | `data/finetune/train.jsonl` | 1 200 exemples | généré par script à partir de 64 gabarits |
| Validation | `data/finetune/val.jsonl` | 120 exemples | 16 gabarits jamais vus à l'entraînement |

Aucune alerte de test n'apparaît dans les données d'entraînement ni de validation (contrôle de similarité). Les jeux de test ont été corrigés après la découverte d'alertes dont le texte contenait déjà la réponse (voir `evaluation/README.md`, « Correction méthodologique »).

## 2. Qwen2.5-3B contre Phi-3.5-mini

| Mesure | Qwen2.5-3B | Phi-3.5-mini |
|---|---|---|
| QCM : accuracy | 86.7 % | 83.3 % |
| alerts_cyber : catégorie | 90.0 % | 87.5 % |
| alerts_cyber : sévérité | 55.0 % | 60.0 % |
| alerts_cyber : technique MITRE | 22.5 % | 32.5 % |
| alerts_cyber : hallucination | 15.0 % | 25.0 % |
| alerts_cyber : latence moyenne par alerte (s) | 2.73 | 4.005 |
| alerts_soc_logs : catégorie | 77.5 % | 85.0 % |
| alerts_soc_logs : sévérité | 35.0 % | 27.5 % |
| alerts_soc_logs : technique MITRE | 22.5 % | 35.0 % |
| alerts_soc_logs : hallucination | 5.0 % | 17.5 % |
| alerts_soc_logs : latence moyenne par alerte (s) | 2.767 | 3.546 |
| Mémoire GPU après chargement (Go) | 5.75 | 7.12 |

![Qwen contre Phi](figures/fig1_qwen_vs_phi.png)

Écarts de bonnes réponses : test exact de McNemar (Qwen contre Phi).

| Jeu | Critère | Qwen seul | Phi seul | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 3 | 2 | 1.000 |
| alerts_cyber | sévérité | 2 | 4 | 0.688 |
| alerts_cyber | technique MITRE | 3 | 7 | 0.344 |
| alerts_soc_logs | catégorie | 0 | 3 | 0.250 |
| alerts_soc_logs | sévérité | 4 | 1 | 0.375 |
| alerts_soc_logs | technique MITRE | 1 | 6 | 0.125 |
| qa_cyber | réponse | 3 | 2 | 1.000 |

## 3. Modèle de base contre modèle fine-tuné (LoRA FP16, 1 époque)

| Mesure | Base | Fine-tuné |
|---|---|---|
| QCM : accuracy | 86.7 % | 86.7 % |
| alerts_cyber : catégorie | 90.0 % | 100.0 % |
| alerts_cyber : sévérité | 55.0 % | 80.0 % |
| alerts_cyber : technique MITRE | 22.5 % | 100.0 % |
| alerts_cyber : hallucination | 15.0 % | 0.0 % |
| alerts_soc_logs : catégorie | 77.5 % | 92.5 % |
| alerts_soc_logs : sévérité | 35.0 % | 27.5 % |
| alerts_soc_logs : technique MITRE | 22.5 % | 85.0 % |
| alerts_soc_logs : hallucination | 5.0 % | 0.0 % |

![Base contre fine-tuné](figures/fig2_base_vs_finetune.png)

Test exact de McNemar (Base contre Fine-tuné) : une p-value inférieure à 0,05 indique un écart peu probablement dû au hasard.

| Jeu | Critère | Base seul | Fine-tuné seul | p-value |
|---|---|---|---|---|
| alerts_cyber | catégorie | 0 | 4 | 0.125 |
| alerts_cyber | sévérité | 1 | 11 | 0.006 (significatif) |
| alerts_cyber | technique MITRE | 0 | 31 | 0.000 (significatif) |
| alerts_soc_logs | catégorie | 0 | 6 | 0.031 (significatif) |
| alerts_soc_logs | sévérité | 6 | 3 | 0.508 |
| alerts_soc_logs | technique MITRE | 0 | 25 | 0.000 (significatif) |
| qa_cyber | réponse | 1 | 1 | 1.000 |

La sévérité est une convention propre à chaque jeu : le modèle a appris celle de nos données d'entraînement, qui diffère de celle de `alerts_soc_logs`. Une baisse de sévérité sur ce jeu n'est donc pas forcément un défaut du modèle.

## 4. Entraînement

| Méthode | Époques | Taux d'apprentissage | Rang LoRA | Durée (min) | Mémoire GPU pic (Go) | Perte de validation |
|---|---|---|---|---|---|---|
| QLoRA 4 bits (NF4) | 3 | 0.0002 | 16 | 34.3 | 5.68 | [0.8105, 0.8603, 0.8681] |
| LoRA FP16 | 1.0 | 0.0002 | 16 | 8.0 | 8.37 | [0.7112] |

![Courbes d'entraînement](figures/fig6_entrainement.png)

La perte d'entraînement devient très faible alors que celle de validation reste élevée : le modèle mémorise les formulations des gabarits (données synthétiques). C'est une limite de notre jeu d'entraînement.

## 5. Optimisation : précision et KV cache

| Précision | VRAM après chargement (Go) | TTFT (s) | Tokens/s avec KV cache | Tokens/s sans KV cache | Gain du KV cache | Sorties identiques |
|---|---|---|---|---|---|---|
| FP16 | 5.75 | 0.108 | 18.6 | 7.1 | × 2.62 | 3 / 3 |
| INT8 | 3.17 | 0.312 | 4.6 | 3.5 | × 1.31 | 1 / 3 |
| INT4 (NF4) | 1.92 | 0.152 | 13.0 | 5.5 | × 2.36 | 3 / 3 |

![Optimisation](figures/fig3_optimisation.png)

Avec bitsandbytes sur Tesla T4, la quantification réduit la mémoire mais ne rend pas la génération plus rapide. Le KV cache accélère la génération sans changer le texte (sauf de rares divergences numériques en INT8).

Attention optimisée de PyTorch (`sdpa`) contre attention standard (`eager`), LoRA FP16 fusionné :

| Implémentation | Tokens/s (avec KV cache) | VRAM pic (Go) |
|---|---|---|
| sdpa | 18.4 | 5.78 |
| eager | 15.1 | 5.78 |

## 6. Serving avec vLLM

Alertes toutes différentes.
| Requêtes simultanées | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Tokens/s (total) | Alertes/s | Alertes/s avec cache |
|---|---|---|---|---|---|---|
| 1 | 0.144 | 0.155 | 2.561 | 24.4 | 0.39 | 0.49 |
| 4 | 0.15 | 0.341 | 2.21 | 112.0 | 1.8 | 1.78 |
| 8 | 0.278 | 0.601 | 2.597 | 187.0 | 3.0 | 2.96 |
| 16 | 0.623 | 1.223 | 3.382 | 275.2 | 4.42 | 4.4 |

![vLLM : concurrence](figures/fig4_vllm_concurrence.png)

Effet du cache de préfixes :
![Cache de préfixes](figures/fig5_cache_prefixes.png)

Avec le prompt actuel, la partie commune du début est trop courte pour être réutilisée ; le cache n'aide que si de longues consignes identiques précèdent l'alerte.

Backend d'attention choisi par vLLM sur Tesla T4 : Triton (`TRITON_ATTN`). FlashAttention 2 n'est pas disponible sur cette carte (capacité de calcul 7.5 ; il faut 8 ou plus).

## 7. Limites

- Jeux de test petits (30 QCM, 40 alertes par jeu) : les intervalles de confiance sont larges et beaucoup d'écarts ne sont pas significatifs.
- Une seule exécution par configuration, sur un GPU partagé dont les performances varient d'une session à l'autre.
- Données d'entraînement synthétiques (gabarits) ; jeux de test rédigés avec l'aide d'un assistant IA ; un contrôle de fuite a corrigé des alertes dont le texte contenait la réponse, mais il reste approximatif.
- La mesure d'hallucination ne couvre que les techniques MITRE inexistantes et les entités inventées (IP, CVE, noms de machines), pas les erreurs de raisonnement dans l'explication.
- Résultats valables pour une Tesla T4 et bitsandbytes ; d'autres GPU ou méthodes de quantification peuvent donner d'autres vitesses.

## 8. Reproduire

Voir `evaluation/README.md` (installation, notebooks Colab et commandes). Régénérer ce document : `python evaluation/make_report.py`.

# Optimisation : précision (FP16, INT8, INT4) et KV cache

Qwen2.5-3B-Instruct, GPU Tesla T4, décodage déterministe. INT8 = LLM.int8 (bitsandbytes), INT4 = NF4 (bitsandbytes). Entre parenthèses : écart en points par rapport à la première configuration.

## Mémoire, chargement et vitesse

| Configuration | Chargement (s) | VRAM après chargement (Go) | VRAM pic (Go) | TTFT (s) | Tokens/s avec KV cache | Tokens/s sans KV cache | Gain du KV cache |
|---|---|---|---|---|---|---|---|
| Base FP16 | 14.0 | 5.75 | 5.78 | 0.108 | 18.6 | 7.1 | × 2.62 |
| Base INT8 | 20.3 | 3.17 | 3.25 | 0.312 | 4.6 | 3.5 | × 1.31 |
| Base INT4 (NF4) | 43.1 | 1.92 | 2.0 | 0.152 | 13.0 | 5.5 | × 2.36 |
| LoRA FP16 fusionné (1 époque) | 23.4 | 5.76 | 5.78 | 0.079 | 18.3 | 8.7 | × 2.1 |

## Qualité : QCM de culture cyber

| Configuration | Accuracy |
|---|---|
| Base FP16 | 86.7 % (+0.0) |
| Base INT8 | 86.7 % (+0.0) |
| Base INT4 (NF4) | 80.0 % (-6.7) |
| LoRA FP16 fusionné (1 époque) | 86.7 % (+0.0) |

## Qualité : alerts_cyber

| Configuration | Catégorie | Sévérité | Technique MITRE | Hallucination | Format invalide |
|---|---|---|---|---|---|
| Base FP16 | 90.0 % (+0.0) | 55.0 % (+0.0) | 22.5 % (+0.0) | 15.0 % | 2.5 % |
| Base INT8 | 90.0 % (+0.0) | 55.0 % (+0.0) | 22.5 % (+0.0) | 12.5 % | 2.5 % |
| Base INT4 (NF4) | 87.5 % (-2.5) | 50.0 % (-5.0) | 22.5 % (+0.0) | 10.0 % | 0.0 % |
| LoRA FP16 fusionné (1 époque) | 100.0 % (+10.0) | 80.0 % (+25.0) | 100.0 % (+77.5) | 0.0 % | 0.0 % |

## Qualité : alerts_soc_logs

| Configuration | Catégorie | Sévérité | Technique MITRE | Hallucination | Format invalide |
|---|---|---|---|---|---|
| Base FP16 | 77.5 % (+0.0) | 35.0 % (+0.0) | 22.5 % (+0.0) | 5.0 % | 2.5 % |
| Base INT8 | 77.5 % (+0.0) | 32.5 % (-2.5) | 15.0 % (-7.5) | 22.5 % | 5.0 % |
| Base INT4 (NF4) | 75.0 % (-2.5) | 37.5 % (+2.5) | 15.0 % (-7.5) | 12.5 % | 2.5 % |
| LoRA FP16 fusionné (1 époque) | 92.5 % (+15.0) | 27.5 % (-7.5) | 85.0 % (+62.5) | 0.0 % | 0.0 % |

## KV cache : mêmes sorties avec et sans ?

| Configuration | Sorties identiques |
|---|---|
| Base FP16 | 3 / 3 |
| Base INT8 | 1 / 3 |
| Base INT4 (NF4) | 3 / 3 |
| LoRA FP16 fusionné (1 époque) | 3 / 3 |

Le KV cache est une optimisation de calcul : en théorie, il ne change pas le texte généré. De petites différences numériques en FP16 peuvent parfois faire diverger un texte long.

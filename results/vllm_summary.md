# Semaine 7 : vLLM, concurrence, cache de prefixes et attention

Modèle : Qwen2.5-3B-Instruct + LoRA FP16 fusionné, GPU Tesla T4, décodage déterministe (température 0).

## vLLM : Prompt actuel, alertes répétées, cache activé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.103 | 0.108 | 1.74 | 2.132 | 35.7 | 0.57 | 0 |
| 4 | 0.093 | 0.107 | 1.935 | 2.366 | 126.8 | 2.04 | 0 |
| 8 | 0.115 | 0.145 | 2.09 | 2.53 | 223.9 | 3.61 | 0 |
| 16 | 0.167 | 0.185 | 2.38 | 2.81 | 377.5 | 6.08 | 0 |

Qualité servie par vLLM (n = 32) : catégorie 100.0 %, technique MITRE 100.0 %, format invalide 0.0 %.

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 26172.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7968561394568706e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 17408.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7968561394568896e+09

## vLLM : Prompt actuel, alertes répétées, cache désactivé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.11 | 0.118 | 1.809 | 2.156 | 34.3 | 0.55 | 0 |
| 4 | 0.138 | 0.312 | 2.119 | 2.564 | 115.8 | 1.87 | 0 |
| 8 | 0.208 | 0.559 | 2.462 | 3.037 | 191.7 | 3.09 | 0 |
| 16 | 0.406 | 1.077 | 3.157 | 4.168 | 291.7 | 4.7 | 0 |

Qualité servie par vLLM (n = 32) : catégorie 100.0 %, technique MITRE 100.0 %, format invalide 0.0 %.

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7968564952346232e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7968564952346413e+09

## vLLM : Consignes longues, alertes répétées, cache activé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.149 | 0.17 | 2.067 | 2.342 | 30.0 | 0.48 | 0 |
| 4 | 0.112 | 0.128 | 2.088 | 2.314 | 116.1 | 1.88 | 0 |
| 8 | 0.129 | 0.203 | 2.282 | 2.569 | 203.0 | 3.28 | 0 |
| 16 | 0.159 | 0.282 | 2.676 | 3.025 | 322.0 | 5.2 | 0 |

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 87720.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7968561394568706e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 70144.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7968561394568896e+09

## vLLM : Consignes longues, alertes répétées, cache désactivé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.228 | 0.24 | 2.238 | 2.615 | 27.7 | 0.45 | 0 |
| 4 | 0.25 | 0.759 | 2.662 | 3.18 | 91.4 | 1.48 | 0 |
| 8 | 0.423 | 1.305 | 3.495 | 4.509 | 135.6 | 2.19 | 0 |
| 16 | 1.134 | 2.636 | 5.242 | 6.779 | 173.6 | 2.8 | 0 |

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7968564952346232e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7968564952346413e+09

## vLLM : Prompt actuel, alertes toutes différentes, cache activé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.121 | 0.141 | 2.053 | 2.481 | 30.4 | 0.49 | 0 |
| 4 | 0.151 | 0.35 | 2.228 | 2.685 | 111.1 | 1.78 | 0 |
| 8 | 0.284 | 0.638 | 2.628 | 3.234 | 184.8 | 2.96 | 0 |
| 16 | 0.754 | 1.245 | 3.395 | 4.495 | 274.0 | 4.4 | 0 |

Qualité servie par vLLM (n = 32) : catégorie 100.0 %, technique MITRE 100.0 %, format invalide 0.0 %.

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 27360.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.796947080248815e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7969470802488418e+09

## vLLM : Prompt actuel, alertes toutes différentes, cache désactivé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.144 | 0.155 | 2.561 | 2.943 | 24.4 | 0.39 | 0 |
| 4 | 0.15 | 0.341 | 2.21 | 2.673 | 112.0 | 1.8 | 0 |
| 8 | 0.278 | 0.601 | 2.597 | 3.215 | 187.0 | 3.0 | 0 |
| 16 | 0.623 | 1.223 | 3.382 | 4.466 | 275.2 | 4.42 | 0 |

Qualité servie par vLLM (n = 32) : catégorie 100.0 %, technique MITRE 100.0 %, format invalide 0.0 %.

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7969474769786882e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.796947476978706e+09

## vLLM : Consignes longues, alertes toutes différentes, cache activé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.165 | 0.173 | 2.36 | 2.694 | 26.1 | 0.42 | 0 |
| 4 | 0.179 | 0.476 | 2.392 | 2.765 | 101.3 | 1.64 | 0 |
| 8 | 0.275 | 0.843 | 2.888 | 3.554 | 161.9 | 2.63 | 0 |
| 16 | 0.709 | 1.612 | 3.965 | 4.885 | 222.5 | 3.62 | 0 |

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 90096.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.796947080248815e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 33536.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.7969470802488418e+09

## vLLM : Consignes longues, alertes toutes différentes, cache désactivé

32 requêtes par niveau de concurrence, 150 tokens générés au maximum.

| Concurrence | TTFT p50 (s) | TTFT p95 (s) | Latence moy. (s) | Latence p95 (s) | Tokens/s (total) | Alertes/s | Erreurs |
|---|---|---|---|---|---|---|---|
| 1 | 0.242 | 0.255 | 2.499 | 2.847 | 24.7 | 0.4 | 0 |
| 4 | 0.257 | 0.762 | 2.704 | 3.179 | 89.8 | 1.45 | 0 |
| 8 | 0.437 | 1.519 | 3.535 | 4.412 | 133.2 | 2.16 | 0 |
| 16 | 0.942 | 2.86 | 5.209 | 6.994 | 173.6 | 2.82 | 0 |

Métriques du cache de prefixes : vllm:prefix_cache_queries_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_queries_created{engine="0",model_name="soc-lora16"} 1.7969474769786882e+09 ; vllm:prefix_cache_hits_total{engine="0",model_name="soc-lora16"} 0.0 ; vllm:prefix_cache_hits_created{engine="0",model_name="soc-lora16"} 1.796947476978706e+09

## Effet du cache de préfixes : Prompt actuel, alertes répétées

Part des tokens du prompt retrouvés dans le cache (serveur avec cache) : 66.5 %.

| Concurrence | TTFT p50 sans cache (s) | TTFT p50 avec cache (s) | TTFT p95 sans / avec (s) | Alertes/s sans cache | Alertes/s avec cache |
|---|---|---|---|---|---|
| 1 | 0.11 | 0.103 | 0.118 / 0.108 | 0.55 | 0.57 |
| 4 | 0.138 | 0.093 | 0.312 / 0.107 | 1.87 | 2.04 |
| 8 | 0.208 | 0.115 | 0.559 / 0.145 | 3.09 | 3.61 |
| 16 | 0.406 | 0.167 | 1.077 / 0.185 | 4.7 | 6.08 |

Attention : les mêmes alertes sont renvoyées à chaque niveau de concurrence ; le cache réutilise donc aussi des prompts déjà vus en entier, ce qui avantage la configuration avec cache. À lire avec les mesures « toutes différentes ».

## Effet du cache de préfixes : Consignes longues, alertes répétées

Part des tokens du prompt retrouvés dans le cache (serveur avec cache) : 85.7 %.

| Concurrence | TTFT p50 sans cache (s) | TTFT p50 avec cache (s) | TTFT p95 sans / avec (s) | Alertes/s sans cache | Alertes/s avec cache |
|---|---|---|---|---|---|
| 1 | 0.228 | 0.149 | 0.24 / 0.17 | 0.45 | 0.48 |
| 4 | 0.25 | 0.112 | 0.759 / 0.128 | 1.48 | 1.88 |
| 8 | 0.423 | 0.129 | 1.305 / 0.203 | 2.19 | 3.28 |
| 16 | 1.134 | 0.159 | 2.636 / 0.282 | 2.8 | 5.2 |

Attention : les mêmes alertes sont renvoyées à chaque niveau de concurrence ; le cache réutilise donc aussi des prompts déjà vus en entier, ce qui avantage la configuration avec cache. À lire avec les mesures « toutes différentes ».

## Effet du cache de préfixes : Prompt actuel, alertes toutes différentes

Part des tokens du prompt retrouvés dans le cache (serveur avec cache) : 0.0 %.

| Concurrence | TTFT p50 sans cache (s) | TTFT p50 avec cache (s) | TTFT p95 sans / avec (s) | Alertes/s sans cache | Alertes/s avec cache |
|---|---|---|---|---|---|
| 1 | 0.144 | 0.121 | 0.155 / 0.141 | 0.39 | 0.49 |
| 4 | 0.15 | 0.151 | 0.341 / 0.35 | 1.8 | 1.78 |
| 8 | 0.278 | 0.284 | 0.601 / 0.638 | 3.0 | 2.96 |
| 16 | 0.623 | 0.754 | 1.223 / 1.245 | 4.42 | 4.4 |

## Effet du cache de préfixes : Consignes longues, alertes toutes différentes

Part des tokens du prompt retrouvés dans le cache (serveur avec cache) : 53.5 %.

| Concurrence | TTFT p50 sans cache (s) | TTFT p50 avec cache (s) | TTFT p95 sans / avec (s) | Alertes/s sans cache | Alertes/s avec cache |
|---|---|---|---|---|---|
| 1 | 0.242 | 0.165 | 0.255 / 0.173 | 0.4 | 0.42 |
| 4 | 0.257 | 0.179 | 0.762 / 0.476 | 1.45 | 1.64 |
| 8 | 0.437 | 0.275 | 1.519 / 0.843 | 2.16 | 2.63 |
| 16 | 0.942 | 0.709 | 2.86 / 1.612 | 2.82 | 3.62 |

## Référence Hugging Face (même GPU)

| Mesure | Valeur |
|---|---|
| LoRA FP16 fusionné, 1 requête : TTFT | 0.079 s |
| LoRA FP16 fusionné, 1 requête : tokens/s | 18.3 |
| Base FP16, lot de 1 (génération par lots) : tokens/s au total | 23.2 |
| Base FP16, lot de 4 (génération par lots) : tokens/s au total | 69.5 |
| Base FP16, lot de 8 (génération par lots) : tokens/s au total | 121.8 |

## Attention : implémentation optimisée (sdpa) contre attention standard (eager)

FlashAttention 2 n'est pas disponible sur la Tesla T4 (architecture Turing) : cette comparaison en est une approximation.

| Implémentation | TTFT (s) | Tokens/s | VRAM pic (Go) | Sorties identiques avec/sans KV cache |
|---|---|---|---|---|
| sdpa | 0.076 | 18.4 | 5.78 | 3 / 3 |
| eager | 0.083 | 15.1 | 5.78 | 3 / 3 |

# Résultats bruts (partie SLM)

Fichiers produits par les scripts de `evaluation/`. Les tableaux et figures de synthèse sont dans `docs/resultats_slm.md`.

| Fichier | Contenu | Produit par |
|---|---|---|
| `benchmark_<étiquette>.json` | qualité d'une configuration : QCM et jeux d'alertes (précision, F1, hallucination, latence, mémoire) | `evaluate.py` |
| `benchmark_<étiquette>_predictions.jsonl` | réponse brute du modèle pour chaque exemple (analyse d'erreurs, tests statistiques) | `evaluate.py` |
| `speed_<étiquette>.json` | vitesse, TTFT, mémoire, avec et sans KV cache | `bench_speed.py` |
| `vllm_<étiquette>.json` | mesures du serveur vLLM : TTFT, latence, débit selon le nombre de requêtes simultanées | `vllm_bench.py` |
| `vllm_server_log_*.txt`, `vllm_attention_backend.txt` | lignes utiles du journal de vLLM (mémoire, cache KV, backend d'attention) | notebooks de la semaine 7 |
| `finetune_<étiquette>.json` | résumé d'un entraînement (paramètres, courbes de perte, durée, mémoire) | `finetune_qlora.py` |
| `benchmark_comparison_*.md`, `optimisation_summary.md`, `vllm_summary.md` | tableaux comparatifs générés | `compare.py`, `optim_report.py`, `vllm_report.py` |
| `avant_correction/` | anciens résultats de qualité, obtenus sur des jeux de test dont le texte contenait la réponse : **ne pas les citer** | historique |

**Étiquettes** : `qwen2.5-3b_fp16` (modèle de base), `phi3.5-mini_fp16`, `qwen2.5-3b_int8`, `qwen2.5-3b_nf4` (INT4), `qwen2.5-3b_lora16_1ep` (LoRA FP16 fusionné), `qwen2.5-3b_qlora_3ep_nf4` (QLoRA INT4). Le suffixe `_v2` désigne une mesure faite sur les **jeux de test corrigés** : ce sont les résultats à utiliser pour la qualité. Les mesures de vitesse, de mémoire et de débit (`speed_*`, `vllm_*`) ne dépendent pas des jeux de test.

Les fichiers `benchmark_diag_*` documentent le diagnostic de la semaine 5 (adaptateur QLoRA appliqué à un modèle FP16, 4 bits ou non fusionné).

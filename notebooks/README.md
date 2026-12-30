# Notebooks Google Colab (partie SLM)

À exécuter sur Colab avec un GPU T4 (menu *Exécution*, *Modifier le type d'exécution*). Chaque notebook décrit ses prérequis en tête (en général : téléverser `evaluation.zip`, le zip du dossier `evaluation/`). Les résultats sont écrits sur Google Drive, dans `cybersoc/results`.

| Notebook | Rôle |
|---|---|
| `week1_env_models/01_setup_gpu_qwen_phi.ipynb` | configuration du GPU, téléchargement et premier test de Qwen et Phi |
| `week4_finetune_qlora.ipynb` | fine-tuning QLoRA (4 bits) |
| `week6_lora_fp16.ipynb` | fine-tuning LoRA directement en FP16, évaluation et vitesse |
| `week7_vllm.ipynb` | serving avec vLLM : attention (`sdpa` / `eager`), cache de préfixes, concurrence (alertes répétées) |
| `week7b_vllm_unique.ipynb` | mêmes mesures vLLM avec des alertes toutes différentes, et relevé du backend d'attention |
| `reeval_v2_jeux_corriges.ipynb` | réévaluation de la qualité sur les jeux de test corrigés (étiquette `_v2`) |

*(Adapter ce tableau aux fichiers réellement présents : `dir notebooks`.)*

# Benchmark, fine-tuning, optimisation et serving des SLM (semaines 2 à 8)

Ce dossier contient les jeux de test cyber, le script de benchmark et le script de comparaison.

## Démarrage rapide

**Où lancer quoi.** L'évaluation, le fine-tuning et le serving des modèles demandent un GPU : on les lance sur Google Colab (GPU T4 gratuit) avec les notebooks de `notebooks/` (voir `notebooks/README.md`). Sur un PC sans GPU, on peut :
- vérifier que les scripts fonctionnent, avec un faux modèle : `python evaluation/evaluate.py --mock --tag test --out-dir <dossier_temporaire>` ;
- régénérer les figures et le document de résultats : `python evaluation/make_report.py`.

**Installation** (Python 3.10 ou plus récent) :
```bash
pip install -r evaluation/requirements.txt
```
Sur Colab, `torch` est déjà installé ; vLLM s'installe à part dans un environnement GPU (`pip install vllm`, 5 à 15 minutes).

**Reproduire les résultats, dans l'ordre**

| Étape | Commande ou notebook |
|---|---|
| 1. Données d'entraînement et contrôle de fuite | `python evaluation/build_finetune_data.py` puis `python evaluation/check_leakage.py` |
| 2. Qualité (Qwen, Phi, INT8, INT4) | `evaluate.py` sur Colab (`reeval_v2_jeux_corriges.ipynb`) |
| 3. Fine-tuning | `finetune_qlora.py --bits 16 --epochs 1` sur Colab (`week6_lora_fp16.ipynb`) |
| 4. Vitesse, mémoire, KV cache | `bench_speed.py` sur Colab |
| 5. Serving vLLM | `merge_adapter.py`, puis `vllm serve` et `vllm_bench.py` (`week7_vllm.ipynb`, `week7b_vllm_unique.ipynb`) |
| 6. Tableaux et figures | `compare.py`, `optim_report.py`, `vllm_report.py`, puis `make_report.py` |

**Structure** : `evaluation/` (scripts et jeux de test), `results/` (résultats bruts, voir `results/README.md`), `docs/` (`resultats_slm.md` et `figures/`), `notebooks/`.

## Contenu
| Fichier | Rôle |
|---|---|
| `data/qa_cyber.jsonl` | 30 QCM de culture cyber (MITRE ATT&CK, CVE/CWE, réseau, Windows, sécurité des LLM) |
| `data/alerts_cyber.jsonl` | 40 alertes SOC rédigées avec l'aide d'un assistant IA, puis relues par l'équipe modèles : 8 catégories, 5 alertes par catégorie, sévérité, technique(s) MITRE acceptée(s) |
| `data/alerts_soc_logs.jsonl` | 40 alertes issues de flux réseau et de logs (backend), même format |
| `data/alerts_val.jsonl` | Validation (120 alertes, formulations inédites) au format alertes ; sert à choisir entre plusieurs adaptateurs, jamais au rapport final |
| `data/mitre_attack_ids.txt` | IDs ATT&CK Enterprise valides (techniques et sous-techniques), extraits de la base officielle MITRE, pour détecter les techniques inventées |
| `evaluate.py` | Évalue un modèle et écrit `results/benchmark_<tag>.json` et `results/benchmark_<tag>_predictions.jsonl` |
| `triage_demo.py` | Essayer le modèle fine-tuné sur une alerte (pour toute l'équipe) |
| `bench_speed.py` | Vitesse et mémoire selon la précision (FP16, INT8, INT4) avec et sans KV cache |
| `optim_report.py` | Tableau de synthèse de l'optimisation (qualité, mémoire, vitesse, KV cache) |
| `merge_adapter.py` | Fusionne un adaptateur LoRA dans le modèle de base (pour vLLM) |
| `vllm_bench.py` | Mesure un serveur vLLM : TTFT, latence, débit selon la concurrence, qualité |
| `vllm_report.py` | Tableau de synthèse de la semaine 7 |
| `check_leakage.py` | Cherche, dans les alertes, les mots qui révèlent la réponse (type d'attaque, nom de malware ou d'exploit) |
| `make_report.py` | Génère les figures (`docs/figures/`) et le document de résultats `docs/resultats_slm.md` à partir de `results/` |
| `compare.py` | Compare deux modèles et écrit `results/benchmark_comparison.md` |
| `build_finetune_data.py` | Génère le dataset de fine-tuning dans `data/finetune/` (train.jsonl, val.jsonl, stats.json) |
| `finetune_qlora.py` | Fine-tuning LoRA / QLoRA ; écrit l'adaptateur (hors dépôt) et `results/finetune_<tag>.json` |

## Format des données
- QCM : `{"id", "question", "options" (4), "answer" (A-D)}`
- Alerte : `{"id", "alert", "category", "severity", "mitre"}` (`mitre` : un ID ou une liste d'IDs acceptés)
- Catégories : brute_force, port_scan, sql_injection, phishing, ransomware, data_exfiltration, privilege_escalation, benign
- Sévérités : low, medium, high, critical

## Métriques
- **Accuracy et F1** : QCM (accuracy) ; alertes (accuracy et macro-F1 de la catégorie, accuracy de la sévérité et de la technique MITRE). Intervalles de confiance à 95 % (Wilson) et test de McNemar pour savoir si l'écart entre deux modèles est significatif.
- **Hallucination** (mesure opérationnelle, appliquée aux alertes) :
  - *technique MITRE inexistante* : l'ID proposé n'existe pas dans ATT&CK ;
  - *entités inventées* : l'explication cite une adresse IP, un CVE ou un nom de machine absent de l'alerte ;
  - *taux global* : au moins l'un des deux cas ci-dessus ;
  - *format invalide* : la réponse n'est pas un JSON avec une catégorie et une sévérité autorisées.
- **Latence** : moyenne, médiane, p95 (requête unique), tokens/s.
- **Débit** : tokens/s et alertes/s avec des lots de 1, 4 et 8 prompts (génération Hugging Face, sans vLLM).
- **Mémoire** : VRAM après chargement, pic en requête unique, pic par taille de lot ; temps de chargement.

## Lancer
```bash
pip install -U transformers accelerate        # sur Colab avec GPU T4
python evaluation/evaluate.py --model Qwen/Qwen2.5-3B-Instruct --tag qwen2.5-3b_fp16
python evaluation/evaluate.py --model microsoft/Phi-3.5-mini-instruct --tag phi3.5-mini_fp16
python evaluation/compare.py --a qwen2.5-3b_fp16 --b phi3.5-mini_fp16
```
Test du script sans GPU : `python evaluation/evaluate.py --mock --tag mock`

## Limites
- Petits jeux de test (30 + 40 + 40 exemples) : les écarts de quelques points ne sont pas significatifs (voir les intervalles de confiance et la p-value).
- `alerts_soc_logs.jsonl` : les 20 premières alertes (flux réseau) citent le type d'attaque dans leur texte (par exemple « SQL injection web attack pattern ») ; la tâche y est donc plus facile. Les deux jeux d'alertes sont toujours rapportés séparément, jamais moyennés.
- La mesure d'hallucination est un indicateur approché : elle ne détecte que les techniques inexistantes et les entités (IP, CVE, noms de machines) inventées, pas les erreurs de raisonnement.
- Décodage déterministe (sans échantillonnage) ; une seule exécution par modèle.

## Fine-tuning LoRA / QLoRA (semaine 4)

**Objectif** : spécialiser un SLM dans le triage d'alertes SOC (catégorie, sévérité, technique MITRE, explication courte, en JSON).

**Dataset** (`build_finetune_data.py`, graine 42) :
- 1 200 exemples d'entraînement (150 par catégorie) et 120 de validation (15 par catégorie), au format conversation (system / user / assistant) avec exactement le prompt du benchmark ;
- généré à partir de 80 gabarits (8 catégories × 10) avec des valeurs aléatoires (IP, machines, comptes, compteurs) ; les formats varient (journaux système, règles SIEM, alertes EDR, phrases libres) ;
- les explications ne citent que des éléments présents dans l'alerte, pour entraîner le modèle à ne rien inventer ;
- 2 gabarits par catégorie sont réservés à la validation (formulations jamais vues à l'entraînement) ;
- toute alerte trop proche d'une alerte des jeux de test (similarité de Jaccard ≥ 0,6) est supprimée : aucune alerte de test n'est dans les données d'entraînement ni de validation ;
- le script vérifie aussi que chaque ID MITRE existe dans ATT&CK.

**Entraînement** (`finetune_qlora.py`) : QLoRA (modèle de base gelé en 4 bits NF4, adaptateurs LoRA de rang 16, alpha 32, sur toutes les couches linéaires), 3 époques, taux d'apprentissage 2e-4, taille de lot effective 16, FP16, perte calculée uniquement sur la réponse de l'assistant. L'adaptateur est stocké hors du dépôt (Google Drive).

**Limites**
- Données synthétiques à gabarits : le modèle peut apprendre les formulations. La validation sur gabarits inédits et, surtout, l'évaluation sur `alerts_soc_logs.jsonl` (autre auteur, autre format) servent à vérifier la généralisation.
- La sévérité est une convention : elle suit les règles du jeu `alerts_cyber.jsonl` et peut différer de celle d'autres jeux (par exemple `alerts_soc_logs.jsonl`).
- La comparaison Base vs Fine-tuned (semaine 5) utilise les jeux de test du benchmark, jamais vus à l'entraînement.

## Comparaison Base vs Fine-tuné (semaine 5)

Le modèle fine-tuné est évalué avec le même script, les mêmes prompts et les mêmes jeux de test que le modèle de base ; seule l'option `--adapter` change (l'adaptateur LoRA est fusionné dans le modèle FP16, donc mémoire et vitesse restent celles du modèle de base).

```bash
python evaluation/evaluate.py --model Qwen/Qwen2.5-3B-Instruct --adapter <dossier_adapter> --tag qwen2.5-3b_qlora_ft
python evaluation/compare.py --a qwen2.5-3b_fp16 --b qwen2.5-3b_qlora_ft
```
Sortie : `results/benchmark_comparison_<a>_vs_<b>.md` (tableau avec colonne de différence en points et tests de McNemar sur la catégorie, la sévérité et la technique MITRE).

**Points de lecture**
- Le QCM sert de contrôle : il ne doit pas baisser (le fine-tuning ne doit pas faire « oublier » les connaissances générales).
- Les gains attendus portent surtout sur la technique MITRE, la sévérité et les techniques inexistantes. Ils reflètent en grande partie l'apprentissage de notre convention d'étiquetage.
- `alerts_cyber.jsonl` ressemble par son style aux données d'entraînement (même auteur) : le gain y est probablement surestimé. `alerts_soc_logs.jsonl` (autre auteur, autre convention de sévérité) est le test le plus indépendant.
- L'adaptateur a été entraîné sur un modèle quantifié en 4 bits (QLoRA) et est appliqué ici au modèle FP16 : pratique courante, mais ce n'est pas exactement la configuration d'entraînement.

## Constats de la semaine 5 (Qwen2.5-3B-Instruct, QLoRA 3 époques)

Chiffres mesurés avec `evaluate.py` sur les jeux de test ; à lire avec les limites ci-dessus (petits jeux, alertes du laboratoire faciles, données d'entraînement synthétiques).

**1. Précision du modèle de base et fusion de l'adaptateur.** L'adaptateur a été entraîné sur le modèle de base quantifié en 4 bits (QLoRA). Appliqué au modèle FP16, il se trompe sur le dernier chiffre des identifiants MITRE (par exemple T1486 devient T1487, qui n'existe pas) : 9 techniques inexistantes sur 80 alertes. Fusionné ou non, le résultat est identique. Appliqué au modèle 4 bits, comme à l'entraînement, il n'y a plus aucune technique inexistante et la technique MITRE est correcte à 96 % (mêmes 80 alertes). Observation sur un seul adaptateur et de petits jeux de test, pas une règle générale. Les fichiers `results/benchmark_diag_*` conservent ce diagnostic.

**2. Comparaison principale : Base 4 bits contre Fine-tuné 4 bits** (même précision, mêmes prompts).

| Jeu | Mesure | Base 4 bits | Fine-tuné 4 bits |
|---|---|---|---|
| QCM | accuracy | 80,0 % | 76,7 % |
| alerts_cyber | catégorie | 87,5 % | 100 % |
| alerts_cyber | sévérité | 52,5 % | 82,5 % |
| alerts_cyber | technique MITRE | 25,0 % | 100 % |
| alerts_cyber | hallucination | 10,0 % | 0 % |
| alerts_soc_logs | catégorie | 92,5 % | 95,0 % |
| alerts_soc_logs | sévérité | 35,0 % | 22,5 % |
| alerts_soc_logs | technique MITRE | 15,0 % | 85,0 % |
| alerts_soc_logs | hallucination | 10,0 % | 0 % |

Le tableau complet avec intervalles de confiance et tests de McNemar est dans `results/benchmark_comparison_qwen2.5-3b_nf4_vs_qwen2.5-3b_qlora_3ep_nf4.md`.

**3. Lecture.** Les gains portent sur la technique MITRE et les identifiants inexistants. Ils reflètent surtout l'apprentissage de notre convention d'étiquetage (une technique par type d'alerte). La sévérité baisse sur `alerts_soc_logs`, qui suit une autre convention. Le QCM reste proche de celui de la base : la quantification en 4 bits explique déjà l'essentiel de l'écart avec le FP16 (86,7 % pour la base FP16).

**4. Vitesse.** En 4 bits avec adaptateur non fusionné, le modèle fine-tuné génère 7,3 tokens/s contre 15,5 pour la base 4 bits. Ce surcoût vient de l'adaptateur non fusionné, pas du fine-tuning lui-même. Piste pour un déploiement rapide : entraîner en LoRA FP16 (`--bits 16`) puis fusionner.

## Utiliser le modèle fine-tuné (pour l'équipe)

Le fine-tuning n'a pas modifié tout le modèle : il a produit un petit fichier, l'**adaptateur LoRA** (environ 120 Mo), qui se superpose à Qwen2.5-3B-Instruct. Pour utiliser le modèle fine-tuné, il faut donc le modèle de base (téléchargé automatiquement depuis Hugging Face) **et** l'adaptateur (lien Google Drive, dossier `adapter`).

**Deux adaptateurs existent** (ils ne sont pas interchangeables, car chacun doit être chargé avec la précision de son entraînement) :

| Adaptateur | Chargement | Vitesse (T4) | Mémoire |
|---|---|---|---|
| **`qwen2.5-3b_lora16_1ep` (recommandé)** : LoRA FP16, 1 époque | modèle FP16, adaptateur fusionné (`--precision fp16`, par défaut) | environ 18 tokens/s | 5,8 Go |
| `qwen2.5-3b_qlora` : QLoRA, 3 époques | modèle 4 bits, adaptateur non fusionné (`--precision nf4`) | environ 6 tokens/s | 2,0 Go |

Utiliser l'adaptateur QLoRA sur un modèle FP16 donne des identifiants MITRE faux (dernier chiffre incorrect) : voir les constats de la semaine 5.

**Essai rapide sur Colab (GPU T4)**
1. Ajouter le dossier `adapter` partagé à son Drive (lien, puis « Ajouter un raccourci dans Drive »).
2. Récupérer `evaluate.py` et `triage_demo.py` depuis ce dossier du dépôt et les téléverser dans Colab.
3. Exécuter :
```python
!pip install -q -U transformers accelerate peft bitsandbytes
from google.colab import drive
drive.mount('/content/drive')
!python triage_demo.py --adapter /content/drive/MyDrive/adapter --alert "15 failed SSH logins from 203.0.113.9 on host web-01 within 2 minutes, then a successful login as root."
```
(Pour l'adaptateur QLoRA, ajouter `--precision nf4`.)

**Entrée** : le texte de l'alerte (dans le prompt défini par `alert_prompt` dans `evaluate.py`, avec `SYSTEM_PROMPT`).

**Sortie** : un JSON avec `category` (brute_force, port_scan, sql_injection, phishing, ransomware, data_exfiltration, privilege_escalation, benign), `severity` (low, medium, high, critical), `mitre` (identifiant ATT&CK ou `none`) et `explanation` (une phrase). Les identifiants valides sont listés dans `data/mitre_attack_ids.txt` : à utiliser pour valider la sortie avant toute action. La phrase d'explication n'est pas évaluée au-delà des entités citées (IP, CVE, machines) : à relire avant de s'y fier.

**Pour l'intégration (agents, API)** : le modèle demande un GPU. Il sera servi sur Colab/Kaggle (vLLM, semaine 7) et appelé par requête HTTP ; d'ici là, les agents peuvent continuer avec des réponses simulées au format ci-dessus.

## Optimisation : précision et KV cache (semaine 6)

**Question** : que gagne-t-on, et que perd-on, en quantifiant le modèle (FP16, INT8, INT4) et avec ou sans KV cache ?

- **Qualité** : `evaluate.py` avec `--load-8bit` (INT8) ou `--load-4bit` (INT4 NF4), sur les mêmes jeux de test que pour FP16.
- **Vitesse et mémoire** : `bench_speed.py` génère un nombre fixe de tokens (96) avec puis sans KV cache, et mesure TTFT, tokens/s, pic de mémoire GPU, et si les textes générés sont identiques.
- **Synthèse** : `optim_report.py` produit `results/optimisation_summary.md`.

```bash
python evaluation/evaluate.py --model Qwen/Qwen2.5-3B-Instruct --load-8bit --tag qwen2.5-3b_int8 --no-throughput
python evaluation/bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision fp16 --tag qwen2.5-3b_fp16
python evaluation/bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision int8 --tag qwen2.5-3b_int8
python evaluation/bench_speed.py --model Qwen/Qwen2.5-3B-Instruct --precision nf4 --tag qwen2.5-3b_nf4
python evaluation/optim_report.py
```

**Limites**
- Les résultats valent pour un GPU Tesla T4 et pour la bibliothèque bitsandbytes : l'INT8 et l'INT4 de bitsandbytes économisent surtout de la mémoire et ne sont pas forcément plus rapides que le FP16. D'autres méthodes (GPTQ, AWQ) ou d'autres moteurs (vLLM, semaine 7) peuvent donner d'autres vitesses.
- Le KV cache ne change pas le texte généré en théorie ; avec Qwen2.5-3B (attention groupée, peu de têtes de clés/valeurs) et des textes courts, sa mémoire est négligeable : son effet principal est sur la vitesse.
- Mesures sur un seul prompt répété (3 répétitions) : la variabilité de Colab peut représenter quelques pourcents.
- L'adaptateur fine-tuné n'a été validé qu'en INT4 NF4 (configuration d'entraînement).

## Constats : LoRA FP16 (semaine 6)

Variante entraînée directement sur le modèle FP16 (`finetune_qlora.py --bits 16 --epochs 1`, 8 minutes sur T4), puis fusionnée dans le modèle. Elle diffère du QLoRA sur deux points (précision d'entraînement et nombre d'époques : 1 au lieu de 3), donc l'écart ne peut pas être attribué à un seul des deux.

| Mesure | Base FP16 | QLoRA INT4 (3 époques) | LoRA FP16 (1 époque) |
|---|---|---|---|
| QCM (accuracy) | 86,7 % | 76,7 % | 86,7 % |
| alerts_cyber : catégorie / sévérité / MITRE | 92,5 / 57,5 / 22,5 % | 100 / 82,5 / 100 % | 100 / 80,0 / 100 % |
| alerts_cyber : hallucination | 5,0 % | 0 % | 0 % |
| alerts_soc_logs : catégorie / sévérité / MITRE | 92,5 / 32,5 / 25,0 % | 95,0 / 22,5 / 85,0 % | 97,5 / 22,5 / 77,5 % |
| alerts_soc_logs : hallucination | 10,0 % | 0 % | 0 % |
| VRAM après chargement | 5,75 Go | 2,03 Go | 5,76 Go |
| Tokens/s (avec KV cache) | 18,7 | 6,2 | 18,5 |

**Règle de décision fixée avant les résultats** : adopter le LoRA FP16 s'il atteint au moins 82 % de moyenne (catégorie, sévérité, MITRE) sur les 40 premières alertes de `alerts_val` avec au plus 2 identifiants MITRE inexistants. Résultat : 88,3 % et 0 identifiant inexistant, donc adopté (le QLoRA INT4 faisait 85 % sur les mêmes alertes).

**Lecture** : même précision qu'à l'entraînement, l'adaptateur ne produit plus d'identifiants MITRE faux, garde le QCM de la base FP16 et retrouve la vitesse de la base. Compromis : 2,8 fois plus de mémoire que le QLoRA INT4. Les écarts entre LoRA FP16 et QLoRA INT4 sur les jeux de test (une à trois alertes sur 40) ne sont pas significatifs. La sévérité reste le point faible (convention propre à nos données, autre sur `alerts_soc_logs`).

## Serving avec vLLM (semaine 7)

**Question** : que gagne-t-on à servir le modèle fine-tuné avec vLLM, plutôt qu'avec Hugging Face, quand plusieurs requêtes arrivent en même temps ?

- **Modèle servi** : Qwen2.5-3B-Instruct avec l'adaptateur LoRA FP16 fusionné (`merge_adapter.py`), en FP16 (la T4 ne gère pas le bfloat16), contexte limité à 2 048 tokens.
- **Serveur** : `vllm serve <dossier> --served-model-name soc-lora16 --dtype half --max-model-len 2048 --gpu-memory-utilization 0.85`, avec `--enable-prefix-caching` ou `--no-enable-prefix-caching`.
- **Client** : `vllm_bench.py` envoie 32 alertes par niveau de concurrence (1, 4, 8 et 16 requêtes simultanées), réponses en flux, et mesure TTFT, latence, tokens/s au total et alertes/s. Il contrôle aussi la qualité servie (catégorie, MITRE, format) et lit les métriques du cache de préfixes.
- **Cache de préfixes** : il ne réutilise que le **début** identique des prompts. Dans notre prompt, l'alerte vient avant les consignes (comme à l'entraînement), donc la partie commune est courte. On mesure donc aussi un scénario d'agent avec de longues consignes communes (`--long-prefix`), où le cache est censé aider davantage.
- **Attention** : FlashAttention 2 n'est pas disponible sur la Tesla T4 ; on compare l'attention optimisée de PyTorch (`sdpa`) à l'attention standard (`eager`), avec `bench_speed.py --attn`.
- **Mémoire** : vLLM réserve à l'avance une fraction fixe de la mémoire GPU (0,85) ; on relève dans son journal la mémoire du modèle, la taille du cache KV et le backend d'attention choisi (`results/vllm_server_log_*.txt`).

```bash
python evaluation/merge_adapter.py --adapter <dossier_adapter> --out /content/merged_lora16
python evaluation/vllm_bench.py --url http://127.0.0.1:8000 --model soc-lora16 --tag lora16_default_cache_on
python evaluation/vllm_report.py
```

**Limites**
- Mesures sur un seul GPU Tesla T4 de Colab, une seule exécution par configuration : variabilité de quelques pourcents.
- Le client et le serveur tournent sur la même machine : le réseau n'est pas mesuré.
- Par défaut, les mêmes 32 alertes sont renvoyées à chaque niveau de concurrence : le cache de préfixes réutilise alors aussi des prompts déjà vus en entier, ce qui le favorise. Le mode `--unique` de `vllm_bench.py` rend chaque requête différente dès le début de l'alerte ; c'est lui qui mesure l'effet des seules consignes communes.
- Le scénario « consignes longues » est artificiel : il illustre l'effet du cache, mais la qualité des réponses n'est pas évaluée avec ces consignes.
- La comparaison avec Hugging Face porte sur un seul modèle et une génération sans cache partagé entre requêtes.

## Volume des données

| Rôle | Jeu | Taille | Provenance |
|---|---|---|---|
| Test (benchmark) | `qa_cyber.jsonl` | 30 QCM | rédigé avec l'aide d'un assistant IA, puis relu |
| Test (benchmark) | `alerts_cyber.jsonl` | 40 alertes (8 catégories × 5) | rédigé avec l'aide d'un assistant IA, puis relu |
| Test (benchmark) | `alerts_soc_logs.jsonl` | 40 alertes | fourni par l'équipe backend (flux réseau et journaux) |
| Choix du modèle | `alerts_val.jsonl` | 120 alertes (15 par catégorie, formulations inédites) | généré par script, jamais utilisé pour le rapport final |
| Entraînement | `data/finetune/train.jsonl` | 1 200 exemples (150 par catégorie) | généré par script (`build_finetune_data.py`, graine 42) à partir de 64 gabarits |
| Validation de l'entraînement | `data/finetune/val.jsonl` | 120 exemples | 16 gabarits réservés, jamais vus à l'entraînement |
| Référence | `mitre_attack_ids.txt` | 706 techniques et sous-techniques ATT&CK | base officielle MITRE (contrôle des identifiants, pas un jeu d'entraînement) |

Les modèles de base (Qwen2.5-3B-Instruct, Phi-3.5-mini-Instruct) sont pré-entraînés par leurs éditeurs : nous ne les ré-entraînons pas, nous les évaluons puis nous ajoutons un adaptateur LoRA. Le benchmark de qualité porte sur 110 éléments de test (30 + 40 + 40) ; les mesures de vitesse et de débit utilisent quelques alertes répétées et ne mesurent pas la qualité. Aucune alerte de test n'apparaît dans les données d'entraînement ni de validation (contrôle de similarité dans `build_finetune_data.py`).

## Correction méthodologique : réponse visible dans le texte des alertes

**Constat** (équipe backend, puis vérifié avec `check_leakage.py`) : dans `alerts_soc_logs.jsonl`, 27 alertes sur 40 contenaient le type d'attaque en toutes lettres ; dans `alerts_cyber.jsonl`, 7 sur 40 contenaient le type d'attaque ou un nom de malware ou d'exploit (alertes 07, 14, 15, 22, 24, 34 et 35). Le modèle n'avait alors qu'à recopier ces mots : les scores de catégorie étaient gonflés (environ 90 % dès le modèle de base) et l'écart entre modèle de base et modèle fine-tuné était masqué.

**Corrections**
- `alerts_soc_logs.jsonl` : version corrigée par l'équipe backend (branche `feature/backend`).
- `alerts_cyber.jsonl` : les 7 alertes ont été reformulées en décrivant seulement les observations (étiquettes inchangées). Contrôle : 0 alerte sur 40 avec un terme révélateur selon `check_leakage.py` ; similarité maximale avec les données d'entraînement et de validation : 0,48 (seuil de rejet : 0,6).
- Les mesures de qualité qui utilisent ces deux jeux ont été refaites (étiquette `_v2` dans `results/`). Les anciens résultats sont conservés dans `results/avant_correction/` à titre d'historique : **ne pas les citer comme résultats**. Les mesures de vitesse, de mémoire et de débit ne dépendent pas des jeux de test et restent valables.

**Données d'entraînement** : selon `check_leakage.py`, 94 alertes sur 1 200 (7,8 %) contiennent un terme révélateur (port scan 25 %, injection SQL, ransomware et phishing 13 % chacun, les quatre autres catégories 0 %). L'entraînement n'a pas été refait : la majorité des exemples ne donne pas le type d'attaque dans le texte, et l'évaluation sur jeux corrigés indique si le modèle fine-tuné a malgré tout appris un raccourci. Le contrôle est approximatif (liste de mots) et ne mesure pas la qualité des étiquettes.

**Limites** : jeux de test toujours petits (40 alertes chacun) ; la liste de mots du contrôle est incomplète (une alerte peut révéler sa catégorie autrement) ; les alertes réécrites l'ont été avec l'aide d'un assistant IA.

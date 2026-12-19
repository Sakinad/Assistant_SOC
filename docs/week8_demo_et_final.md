# Semaine 8 — Démo de 5 minutes, tests finaux, section « agents et réponse »

> Auteure : Chayma. Jalons J5 (gel du code) et J6 (tout prêt).
> Fichiers : `scripts/agents_demo_soc.py`, `tests/test_agents_demo.py`, ce document,
> `docs/readme_section_agents.md` (à copier dans le README final de Maroua).

## 1. Lancer la démo

```powershell
.venv\Scripts\activate
python scripts/agents_demo_soc.py            # enchaîné, pour l'enregistrement vidéo
python scripts/agents_demo_soc.py --pause    # attend Entrée entre les actes, pour une démo en direct
```

Avec le vrai modèle et le vrai corpus (si disponibles le jour J) : renseigner `CYBERSOC_LLM_URL`,
`NEO4J_*` et avoir `data/processed/chunks.jsonl`. La première ligne de la démo affiche ce qui est réel et ce
qui est simulé, **dis-le à voix haute** : un jury préfère un mock annoncé à un mock découvert.

## 2. Déroulé chronométré (≈ 5 min)

| Temps | Acte | Ce que tu montres | Ce que tu dis (une phrase) |
|---|---|---|---|
| 0:00 – 0:30 | Intro | la ligne d'en-tête (modèle, corpus, graphe, exécution) | « Alerte Wazuh → décision humaine → action contrôlée, tout est tracé. » |
| 0:30 – 2:00 | **1. Attaque de bout en bout** | triage, passages cités, score de risque, action *proposée*, aperçu, approbation par Chayma, état du bac à sable, pistes d'audit | « Rien n'est exécuté avant l'approbation d'une personne, et l'action reste dans un bac à sable. » |
| 2:00 – 2:50 | **2. Le faux négatif corrigé** | « User missed the password » escaladée | « Un test a révélé un trou ; on l'a corrigé et on garde une règle de secours. » |
| 2:50 – 3:50 | **3. Personne ne peut piéger les agents** | texte injecté ignoré (cible lue dans les champs de l'alerte) ; approbateur non autorisé → rejeté | « Le texte d'une alerte est une donnée, jamais un ordre. » |
| 3:50 – 4:30 | **4. Annuler et prouver** | annulation, journal chaîné intact, puis altéré à la main → détecté | « Chaque action est réversible et le journal est infalsifiable sans que ça se voie. » |
| 4:30 – 5:00 | **5. L'analyste n'est pas noyé** | alerte bénigne fermée seule + ligne de bilan | « Les cas évidents ne coûtent aucun temps humain. » |

Karima monte la vidéo avec toi (plan S8) : enregistrer le terminal à 1920×1080, police ≥ 16 pt, une prise par acte.

## 3. Si la démo plante le jour J

1. `python scripts/agents_demo_soc.py` fonctionne **sans réseau, sans GPU, sans Neo4j** : c'est le plan B.
2. Modèle injoignable : le workflow n'échoue pas, il renvoie l'alerte à un humain (« model unusable »).
3. Garde l'enregistrement vidéo comme sauvegarde.

## 4. Tests finaux (à lancer avant le gel du code)

```powershell
pytest -q                                         # toute la suite
pytest -q tests/test_agents_*.py tests/test_api*.py tests/test_integration_kb.py   # la part « agents »
python scripts/agents_demo_soc.py                 # la démo doit aller au bout
python scripts/agents_experiment.py               # le rapport doit se régénérer
```

Dernière exécution à la rédaction, sur un environnement sans `chromadb` ni `mlflow` :
453 réussis, 5 ignorés (ceux qui exigent ces deux paquets). À relancer sur ta machine et sur celle de l'intégration.

Vérifications de sécurité avant de pousser (à faire à chaque PR, pas seulement la dernière) :

* `git status` puis ajout fichier par fichier, jamais `git add .` ;
* aucun `.env`, aucun jeton, aucun mot de passe dans le diff : `git diff --cached | Select-String -Pattern "token|password|secret|api_key"` ;
* aucun fichier temporaire (`branches.txt`, `history.txt`, `diff_*.txt`, `*_files.txt`).

## 5. Points ouverts à signaler à l'équipe (honnêtement)

| Sujet | Qui | État |
|---|---|---|
| Dépôt **public** alors que le plan impose un dépôt privé ; `docs/api.md` montre des identifiants par défaut (`admin / changeme123`) | Sakina | à passer en privé ou à retirer, et à changer si déjà utilisés |
| Racine du dépôt : fichiers parasites `T1194`, `T1487`, `prédit)`, résultats `benchmark_*.json` en double dans `results/` | Fati | à ranger avant le gel |
| Dashboard : champ libre « approbateur » incompatible avec le mode `users` | Karima | ne plus l'envoyer (§ semaine 7) |
| Passages RAG injectés dans le prompt de triage | Chayma + Fati + Maroua | décision à prendre, puis mesure avec `agents_experiment.py` |
| Modèle fine-tuné servi sur une URL | Fati | nécessaire pour remplacer le stub dans l'expérience et la démo |
| Fichiers Threat Intelligence (`data/raw/kev`, `data/raw/attack`) | Maroua / Karima | à télécharger sur la machine de démo (jamais dans Git) |

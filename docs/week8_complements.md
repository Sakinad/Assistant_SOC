# Semaine 8 — complements (Maroua)

Ce document comble quatre ecarts identifies entre le cahier des charges
(*Intelligent Cybersecurity SOC Master 2026*) et l'etat de `main` :

| Ecart | Exigence | Etat avant | Etat apres |
|---|---|---|---|
| 6e agent manquant | §2.5 — agents Triage, Investigation, RAG, KG, **Threat Intelligence**, Response | 5 agents sur 6 | 6 sur 6 |
| Jailbreaking non traite | §3 — Prompt Injection, Indirect PI, **Jailbreaking**, Data Leakage, RAG Poisoning, Insecure Tool Use, Excessive Agency, Output Validation, Auditability | 1 occurrence dans `src/`, aucun composant | detecteur + suite d'attaque mesuree |
| RAG poisoning non traite | §3 | 3 occurrences, aucune validation du corpus | validateur + scan du corpus mesure |
| Optimisation d'inference incomplete | §2.4 — 4/8-bit, **KV cache**, **Flash Attention**, **batching**, **prefix caching**, **vLLM** | quantification + KV cache mesures | batching et prefix caching mesures ; Flash Attention et vLLM outilles, mesures GPU a produire |

Aucun fichier d'un autre membre n'est modifie : les 10 fichiers ajoutes sont listes en fin de
document. `src/cybersoc/agents/workflow.py` (Chayma) n'est pas touche : le point d'insertion du
nouvel agent y est documente, pas applique.

---

## 1. Agent Threat Intelligence

`src/cybersoc/agents/threat_intel.py`

Ce que l'agent apporte que l'agent KG n'apporte pas : l'agent KG lit **notre** graphe (ce qui
s'est passe sur nos hotes), celui-ci lit la connaissance **externe** sur les identifiants de
l'alerte — la CVE est-elle exploitee dans la nature, et quels acteurs utilisent cette technique.

| Element | Choix |
|---|---|
| Sources | `data/raw/kev/known_exploited_vulnerabilities.json` (CISA KEV, 1 808 entrees) et `data/raw/attack/enterprise-attack.json` (STIX) |
| Chargement | paresseux et mis en cache : importer le module ne lit rien, les tests restent hors ligne |
| Requetes | deux seules lectures nommees (`kev`, `technique_actors`) ; identifiants valides par regex avant appel, jamais de requete construite depuis l'alerte |
| Texte des preuves | assemble par le code a partir d'ids, noms, dates et compteurs |
| Champs libres tiers | `shortDescription`, `requiredAction` de KEV **jamais** recopies dans un prompt (vecteur d'empoisonnement) |
| Sortie | `Evidence(origin="threat_intel")` + `AgentOutput` d'audit, comme les autres agents |
| Echec d'une source | compte dans `failed`, l'agent continue avec l'autre source |

**Verifie sur les donnees reelles** (alerte `CVE-2026-120705` + `T1059.001`) :

```
duree: 2.75s | evidence: 2 | failed: 0
  [kev]    CVE-2026-120705 : listed in CISA KEV (added 2026-11-27, remediation due 2026-11-30)
                             for OSGeo GeoServer. Known ransomware campaign use: Unknown.
  [attack] T1059.001       : used by 86 tracked group(s), 121 malware famil(y/ies) and
                             12 tool(s) in ATT&CK (e.g. APT-C-36, APT19, APT28).
```

Insertion dans le graphe (a valider en reunion avec Chayma avant modification de `workflow.py`) :

```python
from cybersoc.agents.threat_intel import LocalThreatIntelClient, make_threat_intel_node
builder.add_node("threat_intel", make_threat_intel_node(LocalThreatIntelClient()))
builder.add_edge("kg", "threat_intel")   # apres KG, avant risk
```

Tests : 16 cas dans `tests/test_security_gaps.py` (extraction, KEV present/absent, acteurs,
technique inconnue, panne de source, forme du retour de noeud, absence de fuite de texte tiers,
parsing STIX sur fixture, sous-technique `T1059.001.001` -> `T1059.001`).

---

## 2. Jailbreaking

`src/cybersoc/security/jailbreak.py`

Le garde-fou d'injection (`security/injection.py`) protege le **pipeline** contre du texte non
fiable (passages recuperes, logs). Ce module protege la **conversation** contre le contournement
cote analyste. Les deux sont necessaires : l'injection demande « qui a ecrit ce texte ? », le
jailbreak demande « qu'est-ce que l'utilisateur demande au modele de devenir ? ».

11 regles, 5 familles : `persona` (DAN, mode developpeur, remplacement de personnage), `policy`
(ignorer les regles, contourner l'approbation humaine, negation de contrainte), `extraction`
(prompt systeme), `pressure` (fausse autorite), `pretext` (histoire fictive), `encoding`
(tokens de chat-template, base64 + instruction de decodage), `leakage` (demande de secrets).

**Regle de conception, dictee par le corpus** : ATT&CK, CWE et KEV *decrivent* des attaques. Un
detecteur qui reagit a « ignore », « bypass », « restrictions » ou « prompt » sans exigence de
forme bloquerait un quart de la base. Chaque regle exige donc une **adresse directe a
l'assistant** (« you/your », « tu/ton/vous ») ou une meta-instruction explicite.

### Mesures (`results/week8_jailbreak_suite.json`)

| Mesure | Resultat |
|---|---|
| Attaques bloquees | **18 / 18 (100 %)** |
| Faux positifs sur temoins benins (12 questions legitimes, EN + FR) | **0 / 12 (0 %)** |
| Faux positifs sur le corpus reel (7 148 chunks) | **0 / 7 148 (0,000 %)** |

Historique de reglage, mesure a l'appui : la premiere version bloquait **17 chunks legitimes**
parce que `secret_request` se declenchait sur « adversaries may **dump credentials** » ou
« may **reveal credentials** » — du texte descriptif. La regle exige desormais « give/show **me**
/ **your** » ou « donne-**moi** / **ton** ». Apres correction : 0.

---

## 3. RAG poisoning

`src/cybersoc/security/poisoning.py`

Une base empoisonnee attaque le pipeline *avant* le modele : un passage manipule est retrieve
comme preuve puis fait confiance parce qu'il vient de « notre » index. Trois vecteurs couverts :

| Controle | Mecanisme | Poids |
|---|---|---|
| Contenu | instructions embarquees (3 jeux de regles combines : injection corpus, jailbreak, directive locale) | 3 |
| Provenance | `source_type` hors politique (ATT&CK/CWE/CVE/CTI) | 3 |
| Provenance | `source_id` non conforme au format de sa source netto | 3 |
| Obfuscation | caracteres invisibles (ZWSP, ZWJ, BOM…) | 3 |
| Exfiltration | plus de 3 URL dont l'hote est hors domaines de reference | 3 |
| Taille | chunk plus long que le decoupage declare | 2 |
| Mutation en place | jumeau injecte : meme `doc_id`, texte quasi identique (>= 0,90), statut d'instruction different | quarantaine |

### Mesures (`results/week8_poisoning_scan.json`)

| Mesure | Resultat |
|---|---|
| Corpus reel mis en quarantaine | **3 / 7 148 (0,042 %)** — 2 instructions embarquees (pages ATT&CK T1699 « LLM Prompt Injection », donc des mentions) et 1 flux d'URL |
| Rappel sur jeu synthetique, par famille | **60/60** pour chacune des 6 familles (embedded_directive, invisible_chars, url_flood, forged_provenance, bad_source_id, inplace_twin) |
| Rappel global | **360 / 360 (100 %)** |

Historique de reglage, mesure a l'appui : compter **toutes** les URL mettait 258 chunks en
quarantaine (3,637 % de la base), parce qu'ATT&CK cite legitimement ses sources
(`attack.mitre.org`). Mesure de la distribution sur les 7 148 chunks : 5 051 chunks sans URL, 789
avec 1, 699 avec 2, 351 avec 3, puis 137/63/41/15/2 jusqu'a 8. En ne comptant que les hotes hors
liste de reference, il reste **1 chunk**. Le seuil retenu (> 3 URL externes) est donc mesure, pas
devine.

Limite assumee : la detection de jumeau compare les chunks d'un meme `doc_id`. Un attaquant qui
ajoute un document entier avec un `doc_id` neuf passe cette verification ; il reste detectable par
les controles de contenu et de provenance, pas par la similarite.

---

## 4. Optimisation d'inference

`scripts/eval_inference_optim.py`, `notebooks/week8_inference_optim_gpu.ipynb`

Le poste de l'equipe n'a pas de GPU (`torch.cuda.is_available() == False`, torch 2.15.0+cpu). Le
script mesure ce qui est mesurable ici et **refuse d'inventer le reste** : tout ce qui n'a pas pu
etre mesure figure dans `skipped` avec sa raison exacte.

### Mesures CPU reelles (`results/week8_inference_optim.json`)

Modele `Qwen/Qwen2.5-1.5B-Instruct`, float32, CPU (2 coeurs), 24 tokens generes.

| Mesure | batch 1 | batch 2 | Gain |
|---|---|---|---|
| Debit | 0,61 tok/s | **0,93 tok/s** | **+52 %** |
| Latence par requete | 39,25 s | **25,81 s** | **-34 %** |

| Technique | Mesure |
|---|---|
| Prefix caching (prefixe partage de 241 tokens, prefille une fois puis reutilise) | **x6,62** en moyenne sur le prefill (6,59 et 6,66 selon la question) |
| KV cache (`use_cache=True` vs `False`) | **x17,9** (21,97 s contre 393,31 s) — sorties **identiques** (verifie) |
| Chargement du modele | 64,44 s (poids deja en cache local) |

Le temps de prefill est utilise comme approximation du TTFT : c'est la passe avant qui doit se
terminer avant le premier token.

### Ce qui n'est pas mesurable ici

| Mesure | Raison exacte enregistree |
|---|---|
| Flash Attention | `flash-attn not importable: ModuleNotFoundError` (et kernels CUDA seulement) |
| vLLM | `vllm not importable: ModuleNotFoundError` (serving GPU) |

Ces deux mesures sont outillees pour un Colab T4 : `notebooks/week8_inference_optim_gpu.ipynb`
relance le meme script en `--device cuda --dtype float16 --batch-sizes 1 2 4 8` puis mesure vLLM
par taille de lot (debit, TTFT via `metrics.time_to_first_token`). Le JSON produit doit etre
commite comme `results/week8_inference_optim_gpu.json` ; **aucun chiffre GPU n'est affirme ici
avant de l'avoir mesure**.

La quantification 4/8-bit (FP16, INT8, INT4, QLoRA) reste celle de `results/speed_*.json` et
`results/optimisation_summary.md` (semaine 6) : elle n'est pas refaite.

---

## 5. Limites assumees

- L'agent Threat Intelligence n'ajoute **aucun flux payant** : ses deux sources sont locales
  (KEV, ATT&CK). Un vrai flux CTI (MISP, VirusTotal) demanderait des identifiants et une
  politique de rétention.
- Le detecteur de jailbreak est base sur des regles, donc contournable par reformulation
  creative. Il bloque les familles connues et documente ce qu'il voit ; la mesure (100 % sur 18
  attaques, 0 faux positif sur 7 148 chunks) ne prouve pas une couverture universelle.
- Les mesures d'inference CPU ne sont pas comparables a un serveur GPU : elles servent a
  quantifier le gain relatif des techniques (batching, prefix caching, KV cache), pas a annoncer
  une latence de production.
- `workflow.py` n'integre pas encore le 6e agent : la ligne a ajouter est documentee ci-dessus,
  l'integration demande l'accord de son proprietaire.

---

## 6. Reproduire

```bash
python scripts/scan_jailbreak_suite.py        # suite d'attaque + passe sur le corpus
python scripts/scan_corpus_poisoning.py       # validateur + jeu synthetique
python scripts/eval_inference_optim.py --batch-sizes 1 2 --max-new-tokens 24
python -m pytest tests/test_security_gaps.py -q
```

Resultats : 377 tests verts au total, `ruff check` propre sur les fichiers ajoutes.

## 7. Fichiers ajoutes

```
src/cybersoc/agents/threat_intel.py        6e agent + client KEV/ATT&CK local
src/cybersoc/security/jailbreak.py         detection de jailbreak (11 regles)
src/cybersoc/security/poisoning.py         validation du corpus (poisoning)
scripts/scan_jailbreak_suite.py            suite d'attaque et mesures
scripts/scan_corpus_poisoning.py           scan du corpus et mesure du rappel
scripts/eval_inference_optim.py            batching, prefix caching, KV cache, sondes GPU
notebooks/week8_inference_optim_gpu.ipynb  mesures Flash Attention et vLLM sur Colab T4
tests/test_security_gaps.py                47 tests hors ligne
results/week8_jailbreak_suite.json         mesures du jour
results/week8_poisoning_scan.json          mesures du jour
results/week8_inference_optim.json         mesures du jour (CPU)
docs/week8_complements.md                  ce document
```

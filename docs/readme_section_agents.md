## Agents et réponse (Chayma)

Un workflow LangGraph transforme une alerte Wazuh en une action **proposée**, validée par un humain et
exécutée dans un bac à sable. Il remplit les six rôles du cahier des charges : Triage, Investigation, RAG,
Knowledge Graph, Threat Intelligence et Réponse.

```
alerte → triage ─┬─ risque faible → fermeture automatique (tracée)
                 └─ sinon → investigation → [RAG ‖ KG ‖ Threat Intel] → risque → réponse
                            → approbation humaine (le graphe s'arrête) → exécution (bac à sable) → audit
```

**Garanties** (chacune est couverte par des tests) :

* aucune action sans approbation humaine ; l'approbateur est l'utilisateur authentifié ;
* la cible d'une action est lue dans les champs de l'alerte, jamais dans son texte ; hôtes protégés et machine attaquée jamais ciblés ;
* ids ATT&CK inventés par le modèle neutralisés ; sortie du modèle validée (schéma strict) ;
* le texte récupéré (RAG) est filtré : source non fiable ou consigne cachée → rejeté ;
* modèle injoignable → l'alerte va à un humain, jamais fermée ;
* toute action est réversible et inscrite dans un journal chaîné par hachage (altération détectée).

**Lancer**

```powershell
python scripts/agents_demo_soc.py          # démo de 5 minutes, sans GPU ni réseau
python scripts/agents_experiment.py        # Single-Agent vs Multi-Agent sur 40 alertes étiquetées
python scripts/serve_api.py                # API (voir docs/api_service.md)
```

Modules réels branchés par variables d'environnement (`.env.example`), sinon mocks **signalés** dans `/health`.
Détails : `docs/agents_workflow.md`, `docs/agents_interfaces.md`, `docs/week5_orchestration.md`,
`docs/week6_sandbox_response.md`, `docs/week7_integration_experience.md`, `docs/week8_demo_et_final.md`.

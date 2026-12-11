# Dashboard CyberSOC AI (React + TypeScript + Vite)

Interface web des incidents. Elle appelle l'API FastAPI de Sakina (`/login`, `/incidents`,
`/incidents/{id}/investigate`).

## Lancer

1. Démarrer l'API (port 8000) : voir `docs/api.md`.
2. Dans ce dossier :

```
npm install
npm run dev
```

Puis ouvrir http://localhost:5173 (identifiants de développement : voir `docs/api.md`).

Autres commandes : `npm run typecheck` (vérification TypeScript), `npm test` (tests),
`npm run build` (typage puis version de production dans `dist/`).

## Fonctionnement

- `vite.config.js` : le navigateur appelle `/api/...` et Vite relaie vers `http://127.0.0.1:8000`.
  Cela évite le CORS sans modifier l'API. En production, il faudra un vrai proxy ou le CORS côté API.
- `src/api.js` : appels à l'API. Le jeton JWT est gardé dans `sessionStorage` (effacé à la
  fermeture de l'onglet). Un `401` ramène à l'écran de connexion.
- `src/utils.js` : gravité (niveaux Wazuh 0-15 regroupés en Faible 0-3, Moyenne 4-7, Élevée 8-11,
  Critique 12-15 : convention de l'équipe), dates, filtres, indicateurs.
- `src/Incidents.jsx` : tableau et filtres (recherche, gravité, technique MITRE, machine).
  Les filtres s'appliquent dans le navigateur sur les 500 derniers incidents.
- `src/Detail.jsx` : détail d'un incident et événements liés (réponse de `/investigate`).

## Typage

Les formes des données de l'API (incident, événements liés, graphe) sont décrites dans
`src/types.ts` : c'est le contrat avec le backend FastAPI. Le mode `strict` de TypeScript est activé.

## Analyse IA et décision (API du workflow de Maroua)

Dans la fenêtre d'un incident, l'onglet « Analyse IA » appelle `/soc/...`, relayé par Vite vers
`http://127.0.0.1:8001` (contrat : `docs/api_service.md`). Lancer l'API : `python scripts/serve_api.py --port 8001`.

- « Expliquer avec l'IA » reprend l'analyse de l'alerte ou la démarre, et affiche explication, sources citées,
  risque, action recommandée et le **mode** (modèle factice ou réel) sans le cacher.
- « Approuver (bac à sable) » / « Rejeter » demandent une confirmation. L'action est exécutée **uniquement dans
  un bac à sable simulé** : aucun système réel n'est modifié.
- Le jeton du workflow est lu dans `frontend/.env.local` (`CYBERSOC_API_TOKEN`, voir `.env.example`) et ajouté par
  le proxy : il n'est jamais envoyé au navigateur.
- Limite connue : le nom de l'approbateur est celui de la connexion, déclaré par le navigateur. Pour qu'il ne soit
  pas falsifiable, l'API devra le déduire du JWT.

## Sécurité

Les textes des alertes viennent de journaux, donc ils ne sont pas fiables : ils sont toujours
affichés comme du texte par React, jamais comme du HTML (`dangerouslySetInnerHTML` est interdit).

## À venir (semaine 7)

Graphe de connaissances de l'incident (client `src/cybersoc/kg/client.py`), explication de
l'IA et bouton d'approbation : ces routes d'API n'existent pas encore.

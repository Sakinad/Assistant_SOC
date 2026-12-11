"""Route GET /incidents/{alert_id}/graph : le graphe Neo4j d'un incident.

Dans app.py, APRÈS la définition de get_current_user, ajouter ces deux lignes :

    from graph_route import make_graph_router
    app.include_router(make_graph_router(get_current_user))

Il faut que le dossier src/ du dépôt soit dans PYTHONPATH et que le .env contienne NEO4J_*.
Les erreurs sont écrites dans le terminal de l'API et résumées dans la réponse.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException

log = logging.getLogger("uvicorn.error")
_kg = None


def _get_kg():
    global _kg
    if _kg is None:
        from cybersoc.kg import KnowledgeGraph

        _kg = KnowledgeGraph.from_settings()   # un seul pilote Neo4j, réutilisé
    return _kg


def make_graph_router(auth_dependency, get_kg=_get_kg) -> APIRouter:
    router = APIRouter()

    @router.get("/incidents/{alert_id}/graph")
    def incident_graph(alert_id: str, user: str = Depends(auth_dependency)):
        try:
            from cybersoc.kg import build_graph

            ctx = get_kg().get_context_for_alert(alert_id)
        except ImportError as exc:
            log.exception("Graphe : module Python introuvable")
            raise HTTPException(
                503, f"Python module not found ({exc.name}). Set $env:PYTHONPATH to the repo's src folder "
                     "before starting uvicorn, and check your pip installs.") from exc
        except Exception as exc:
            log.exception("Graphe : accès à Neo4j impossible")
            raise HTTPException(
                503, "Neo4j unavailable or misconfigured (see the API terminal).") from exc
        if ctx is None:
            return {"found": False, "nodes": [], "links": [], "more": {}}
        try:
            graph = build_graph(ctx)
        except Exception as exc:
            log.exception("Graphe : construction impossible")
            raise HTTPException(
                500, "Error while building the graph (see the API terminal).") from exc
        return {"found": True, **graph}

    return router

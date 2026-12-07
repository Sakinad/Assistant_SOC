"""Route GET /incidents/{alert_id}/graph : le graphe Neo4j d'un incident.

Dans app.py, APRÈS la définition de get_current_user, ajouter ces deux lignes :

    from graph_route import make_graph_router
    app.include_router(make_graph_router(get_current_user))

Il faut que le dossier src/ du dépôt soit dans PYTHONPATH et que le .env contienne NEO4J_*.
"""
from fastapi import APIRouter, Depends, HTTPException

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
        from cybersoc.kg import build_graph

        try:
            ctx = get_kg().get_context_for_alert(alert_id)
        except Exception as exc:
            raise HTTPException(503, "Neo4j indisponible ou mal configuré") from exc
        if ctx is None:
            return {"found": False, "nodes": [], "links": [], "more": {}}
        return {"found": True, **build_graph(ctx)}

    return router

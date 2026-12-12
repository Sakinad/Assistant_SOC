"""FastAPI application exposing the SOC workflow.

Five routes, no more: the dashboard needs to start an alert, watch it, decide,
read the knowledge base and check that the service is alive.

Authentication is a single bearer token (``CYBERSOC_API_TOKEN``). When the
variable is empty the API runs unauthenticated **and says so in ``/health``** —
acceptable on a lab laptop, never on a shared network.
"""

from __future__ import annotations

import os
import secrets
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from cybersoc.api.service import SOCService, build_default_service

API_VERSION = "0.2.0"  # contrat figé pour le dashboard (docs/api_service.md)


class DecisionIn(BaseModel):
    """Human decision on a pending action."""

    decision: str = Field(pattern="^(approved|rejected)$")
    approver: str = Field(min_length=1, max_length=64)
    comment: str | None = Field(default=None, max_length=300)


def create_app(
    service: SOCService | None = None,
    *,
    token: str | None = None,
    cors_origins: list[str] | None = None,
) -> FastAPI:
    app = FastAPI(
        title="CyberSOC AI",
        version=API_VERSION,
        description="Workflow SOC : triage, preuves citées, approbation humaine.",
    )
    app.state.service = service or build_default_service()
    app.state.token = token if token is not None else os.getenv("CYBERSOC_API_TOKEN", "")

    origins = cors_origins or [
        item.strip()
        for item in os.getenv("CYBERSOC_CORS_ORIGINS", "http://localhost:5173").split(",")
        if item.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["GET", "POST"],
        allow_headers=["authorization", "content-type"],
    )

    def require_token(request: Request) -> None:
        expected = request.app.state.token
        if not expected:
            return
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        if not secrets.compare_digest(header.removeprefix("Bearer ").strip(), expected):
            raise HTTPException(status_code=401, detail="invalid token")

    guard = [Depends(require_token)]

    @app.get("/health")
    def health(request: Request) -> dict[str, Any]:
        payload = request.app.state.service.health()
        payload["api_version"] = API_VERSION
        payload["auth"] = "token" if request.app.state.token else "open"
        return payload

    @app.post("/alerts", dependencies=guard)
    def start_alert(alert: dict[str, Any]) -> dict[str, Any]:
        if not alert.get("alert_id") or not alert.get("hostname"):
            raise HTTPException(status_code=422, detail="alert_id and hostname are required")
        return app.state.service.start(alert)

    @app.get("/alerts", dependencies=guard)
    def list_alerts() -> list[dict[str, Any]]:
        return app.state.service.list_runs()

    @app.get("/alerts/{thread_id}", dependencies=guard)
    def get_alert(thread_id: str) -> dict[str, Any]:
        run = app.state.service.get(thread_id)
        if run is None:
            raise HTTPException(status_code=404, detail="unknown thread_id")
        return run

    @app.post("/alerts/{thread_id}/decision", dependencies=guard)
    def decide(thread_id: str, decision: DecisionIn) -> dict[str, Any]:
        run = app.state.service.get(thread_id)
        if run is None:
            raise HTTPException(status_code=404, detail="unknown thread_id")
        if run["status"] != "awaiting_approval":
            raise HTTPException(status_code=409, detail=f"workflow is {run['status']}")
        return app.state.service.decide(thread_id, decision.model_dump())

    @app.get("/knowledge/search", dependencies=guard)
    def search(
        q: str = Query(min_length=2, max_length=300),
        top_k: int = Query(default=5, ge=1, le=10),
    ) -> list[dict[str, Any]]:
        return app.state.service.search(q, top_k=top_k)

    return app

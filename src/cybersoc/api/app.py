"""FastAPI application exposing the SOC workflow.

Five routes, no more: the dashboard needs to start an alert, watch it, decide,
read the knowledge base and check that the service is alive.

Authentication has three modes, reported by ``/health`` (``auth`` and ``approver_source``):

* ``users``  — ``CYBERSOC_API_USERS="token1:chayma,token2:sakina"``. Each token belongs to one
  person; **the approver recorded in the audit trail is that person**, never a field of the
  request body. This is the mode to use as soon as the API is shared (week 7);
* ``token``  — legacy single shared token (``CYBERSOC_API_TOKEN``). The caller names the approver,
  so the audit trail is only as honest as the caller: ``approver_source`` says ``request_body``;
* ``open``   — nothing set: lab laptop only.
"""

from __future__ import annotations

import os
import re
import secrets
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from cybersoc.api.service import SOCService, build_default_service

API_VERSION = "0.3.0"  # 0.3 : approbateur authentifié + POST /alerts/{id}/undo (docs/api_service.md)


_USER_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def parse_users(raw: str | None) -> dict[str, str]:
    """``"token:name,token2:name2"`` -> ``{token: name}``. Malformed entries are refused loudly."""
    users: dict[str, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        token, _, name = item.partition(":")
        if not token or not _USER_NAME.match(name):
            raise ValueError("CYBERSOC_API_USERS entries must look like token:name")
        users[token] = name
    return users


class DecisionIn(BaseModel):
    """Human decision on a pending action.

    ``approver`` is only honoured in the legacy modes. With ``CYBERSOC_API_USERS`` the approver is
    the authenticated user: sending another name is refused (403), sending the same name is fine.
    """

    decision: str = Field(pattern="^(approved|rejected)$")
    approver: str | None = Field(default=None, min_length=1, max_length=64)
    comment: str | None = Field(default=None, max_length=300)


class UndoIn(BaseModel):
    reason: str = Field(default="", max_length=300)


def create_app(
    service: SOCService | None = None,
    *,
    token: str | None = None,
    cors_origins: list[str] | None = None,
    users: dict[str, str] | None = None,
) -> FastAPI:
    app = FastAPI(
        title="CyberSOC AI",
        version=API_VERSION,
        description="Workflow SOC : triage, preuves citées, approbation humaine.",
    )
    app.state.service = service or build_default_service()
    app.state.token = token if token is not None else os.getenv("CYBERSOC_API_TOKEN", "")
    app.state.users = users if users is not None else parse_users(os.getenv("CYBERSOC_API_USERS"))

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

    def require_token(request: Request) -> str | None:
        """Authenticate the caller; return the user name in ``users`` mode, else ``None``."""
        header = request.headers.get("authorization", "")
        presented = header.removeprefix("Bearer ").strip() if header.startswith("Bearer ") else ""
        registered = request.app.state.users
        if registered:
            if not presented:
                raise HTTPException(status_code=401, detail="missing bearer token")
            found: str | None = None
            for known, name in registered.items():      # no early exit: constant-ish time
                if secrets.compare_digest(presented, known):
                    found = name
            if found is None:
                raise HTTPException(status_code=401, detail="invalid token")
            return found
        expected = request.app.state.token
        if not expected:
            return None
        if not presented:
            raise HTTPException(status_code=401, detail="missing bearer token")
        if not secrets.compare_digest(presented, expected):
            raise HTTPException(status_code=401, detail="invalid token")
        return None

    guard = [Depends(require_token)]

    @app.get("/health")
    def health(request: Request) -> dict[str, Any]:
        payload = request.app.state.service.health()
        payload["api_version"] = API_VERSION
        users, token = request.app.state.users, request.app.state.token
        payload["auth"] = "users" if users else ("token" if token else "open")
        payload["approver_source"] = "authenticated_user" if users else "request_body"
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

    @app.post("/alerts/{thread_id}/decision")
    def decide(
        thread_id: str, decision: DecisionIn, identity: str | None = Depends(require_token)
    ) -> dict[str, Any]:
        if identity is not None:                       # users mode: the token decides who approves
            if decision.approver not in (None, identity):
                raise HTTPException(
                    status_code=403, detail="approver must match the authenticated user"
                )
            approver = identity
        elif decision.approver:                        # legacy modes: declared by the caller
            approver = decision.approver
        else:
            raise HTTPException(status_code=422, detail="approver is required in this auth mode")
        run = app.state.service.get(thread_id)
        if run is None:
            raise HTTPException(status_code=404, detail="unknown thread_id")
        if run["status"] != "awaiting_approval":
            raise HTTPException(status_code=409, detail=f"workflow is {run['status']}")
        payload = {**decision.model_dump(), "approver": approver}
        return app.state.service.decide(thread_id, payload)

    @app.post("/alerts/{thread_id}/undo")
    def undo(
        thread_id: str, body: UndoIn, identity: str | None = Depends(require_token)
    ) -> dict[str, Any]:
        """Revert an executed, reversible action. Needs a named user: an anonymous undo is refused."""
        if identity is None:
            raise HTTPException(
                status_code=403, detail="undo needs an authenticated user (set CYBERSOC_API_USERS)"
            )
        try:
            result = app.state.service.undo(thread_id, identity, body.reason)
        except PermissionError:
            raise HTTPException(status_code=403, detail="not authorized to undo this action") from None
        except ValueError as exc:                      # nothing executed / not reversible / already undone
            raise HTTPException(status_code=409, detail=str(exc)[:200]) from None
        if result is None:
            raise HTTPException(status_code=404, detail="unknown thread_id")
        return result

    @app.get("/knowledge/search", dependencies=guard)
    def search(
        q: str = Query(min_length=2, max_length=300),
        top_k: int = Query(default=5, ge=1, le=10),
    ) -> list[dict[str, Any]]:
        return app.state.service.search(q, top_k=top_k)

    return app

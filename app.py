from dotenv import load_dotenv
load_dotenv()
import json
import sqlite3
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from auth import verify_user, create_token, decode_token
from datetime import datetime, timezone
from pydantic import BaseModel

app = FastAPI(title="CyberSOC AI API")
from fastapi.middleware.cors import CORSMiddleware
import os

MAROUA_API_URL = "http://127.0.0.1:8001"
MAROUA_API_TOKEN = os.getenv("CYBERSOC_API_TOKEN") 

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def query(sql, params=()):
    db = sqlite3.connect("alerts.db")
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute(sql, params)]
    db.close()
    return rows

def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    user = decode_token(token)
    if not user or not user.get("username"):
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")
    return user
from graph_route import make_graph_router
app.include_router(make_graph_router(get_current_user))

@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    user = verify_user(form.username, form.password)
    if not user:
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    token = create_token(user["username"], user["role"])
    return {"access_token": token, "token_type": "bearer"}


@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/incidents")
def list_incidents(
    category: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    user: str = Depends(get_current_user),
):
    sql = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if category:
        sql += " AND mitre_technique = ?"
        params.append(category)
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    sql += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)
    return query(sql, params)

@app.get("/incidents/{alert_id}/investigate")
def investigate(alert_id: str, user: str = Depends(get_current_user)):
    rows = query("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    alert = rows[0]
    related = query(
        "SELECT alert_id, timestamp, rule_desc, severity FROM alerts "
        "WHERE (hostname = ? OR src_ip = ?) AND alert_id != ? "
        "ORDER BY timestamp DESC LIMIT 10",
        (alert["hostname"], alert["src_ip"], alert_id),
    )
    return {"alert": alert, "related_events": related}

class ApprovalRequest(BaseModel):
    decision: str  # "approved" ou "rejected"
    comment: str | None = None

@app.post("/incidents/{alert_id}/approve")
def approve_incident(
    alert_id: str,
    body: ApprovalRequest,
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "analyst":
        raise HTTPException(status_code=403, detail="Role insuffisant pour approuver")
    user = current_user["username"]
    rows = query("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Alerte introuvable")

    decided_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    db = sqlite3.connect("alerts.db")
    db.execute(
        "UPDATE alerts SET approval_status = ?, approved_by = ?, approved_at = ? WHERE alert_id = ?",
        (body.decision, user, decided_at, alert_id),
    )
    db.commit()
    db.close()

    log_action(user, f"incident_{body.decision}", alert_id, body.comment or "")

    # Format exact attendu par ApprovalDecision de Chayma (pour son SOCWorkflow.resume)
    approval_payload = {
        "alert_id": alert_id,
        "decision": body.decision,
        "approver": user,
        "comment": body.comment,
        "decided_at": decided_at,
    }

    return approval_payload
@app.post("/incidents/{alert_id}/approve")
def approve_incident(
    alert_id: str,
    body: ApprovalRequest,
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "analyst":
        raise HTTPException(status_code=403, detail="Role insuffisant pour approuver")
    user = current_user["username"]

    if body.decision not in ("approved", "rejected"):
        raise HTTPException(status_code=400, detail="decision doit être 'approved' ou 'rejected'")

    rows = query("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    if not rows:
        raise HTTPException(status_code=404, detail="Alerte introuvable")

    decided_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    db = sqlite3.connect("alerts.db")
    db.execute(
        "UPDATE alerts SET approval_status = ?, approved_by = ?, approved_at = ? WHERE alert_id = ?",
        (body.decision, user, decided_at, alert_id),
    )
    db.commit()
    db.close()

    log_action(user, f"incident_{body.decision}", alert_id, body.comment or "")

    approval_payload = {
        "alert_id": alert_id,
        "decision": body.decision,
        "approver": user,
        "comment": body.comment,
        "decided_at": decided_at,
    }

    # Transmission a l'API de Maroua (thread_id = alert_id, voir sa doc section 7)
    headers = {"Authorization": f"Bearer {MAROUA_API_TOKEN}"} if MAROUA_API_TOKEN else {}
    try:
        resp = httpx.post(
            f"{MAROUA_API_URL}/alerts/{alert_id}/decision",
            headers=headers,
            json={"decision": body.decision, "approver": user, "comment": (body.comment or "")[:300]},
            timeout=10,
        )
        if resp.status_code == 409:
            log_action(user, "workflow_already_completed", alert_id, "")
            approval_payload["execution"] = resp.json()
        elif resp.status_code == 404:
            log_action(user, "workflow_unknown_thread", alert_id, "thread_id introuvable chez Maroua")
        else:
            resp.raise_for_status()
            run = resp.json()
            approval_payload["execution"] = run
            log_action(user, "workflow_executed", alert_id, str(run.get("status")))
    except httpx.RequestError as exc:
        log_action(user, "forward_failed", alert_id, str(exc))

    return approval_payload

def log_action(actor, action, alert_id, details=""):
    db = sqlite3.connect("alerts.db")
    db.execute(
        "INSERT INTO audit_log (timestamp, actor, action, alert_id, details) VALUES (?, ?, ?, ?, ?)",
        (datetime.utcnow().isoformat(), actor, action, alert_id, details),
    )
    db.commit()
    db.close()

class AgentOutput(BaseModel):
    agent_name: str
    input: dict
    output: dict
    tool_calls: list[dict] = []
    model: str | None = None
    latency_ms: float | None = None
    timestamp: str

@app.post("/agent-results")
def store_agent_result(result: AgentOutput, user: str = Depends(get_current_user)):
    alert_id = result.input.get("alert_id") or result.output.get("alert_id")
    log_action(result.agent_name, "agent_step", alert_id, json.dumps(result.output))
    return {"status": "stored", "agent_name": result.agent_name}

@app.get("/audit-log")
def get_audit_log(limit: int = 100, user: str = Depends(get_current_user)):
    return query("SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?", (limit,))

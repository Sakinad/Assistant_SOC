import json
import sqlite3
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from auth import verify_user, create_token, decode_token
from datetime import datetime, timezone
from pydantic import BaseModel

app = FastAPI(title="CyberSOC AI API")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def query(sql, params=()):
    db = sqlite3.connect("alerts.db")
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute(sql, params)]
    db.close()
    return rows

def get_current_user(token: str = Depends(oauth2_scheme)):
    username = decode_token(token)
    if not username:
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")
    return username

@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    if not verify_user(form.username, form.password):
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    token = create_token(form.username)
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
    user: str = Depends(get_current_user),
):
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

    # Format exact attendu par ApprovalDecision de Chayma (pour son SOCWorkflow.resume)
    approval_payload = {
        "alert_id": alert_id,
        "decision": body.decision,
        "approver": user,
        "comment": body.comment,
        "decided_at": decided_at,
    }

    return approval_payloady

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

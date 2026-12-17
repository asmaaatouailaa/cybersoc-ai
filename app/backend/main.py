from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm

from mock_data import ALERTS, KG, ACTIONS, INVESTIGATIONS
from response.validate import validate_action
from response.sandbox import execute_sandbox
from audit import log_event, read_events
from auth import USERS, verify_password, create_token, get_current_user, require_role
from datetime import datetime, timezone
from response.integrity import action_fingerprint

app = FastAPI(title="CyberSOC AI")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                   allow_methods=["*"], allow_headers=["*"])

ANY_ROLE = Depends(get_current_user)
APPROVER = Depends(require_role("approbateur", "administrateur"))


def find_action(action_id: str) -> dict:
    for a in ACTIONS:
        if a["action_id"] == action_id:
            return a
    raise HTTPException(404, "Action inconnue")

APPROVALS: dict[str, dict] = {}     # action_id -> {"hash", "by", "at"} (en mémoire, comme les actions)

# --- Authentification -------------------------------------------------------
@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    u = USERS.get(form.username)
    if not u or not verify_password(form.password, u["hash"]):
        log_event("login_failed", username=form.username)
        raise HTTPException(401, "Identifiants invalides")
    log_event("login_ok", username=form.username, role=u["role"])
    return {"access_token": create_token(form.username, u["role"]), "token_type": "bearer"}


@app.get("/me")
def me(user: dict = ANY_ROLE): return user


# --- Lecture (tous les rôles) ----------------------------------------------
@app.get("/alerts")
def list_alerts(user: dict = ANY_ROLE): return ALERTS

@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str, user: dict = ANY_ROLE):
    for a in ALERTS:
        if a["alert_id"] == alert_id: return a
    raise HTTPException(404, "Alerte inconnue")

@app.get("/kg/{alert_id}")
def get_kg(alert_id: str, user: dict = ANY_ROLE):
    return KG.get(alert_id, {"nodes": [], "edges": []})

@app.get("/investigations/{alert_id}")
def get_investigation(alert_id: str, user: dict = ANY_ROLE):
    inv = INVESTIGATIONS.get(alert_id)
    if not inv:
        raise HTTPException(404, "Aucune investigation pour cette alerte")
    return inv

@app.get("/actions")
def list_actions(user: dict = ANY_ROLE): return ACTIONS

@app.get("/audit")
def audit_log(limit: int = 200, user: dict = ANY_ROLE): return read_events(limit)


# --- Actions ----------------------------------------------------------------
@app.post("/actions/{action_id}/validate")
def validate(action_id: str, user: dict = ANY_ROLE):
    a = find_action(action_id)
    if a["status"] != "proposed":
        raise HTTPException(409, f"Statut « {a['status']} » : validation impossible")
    r = validate_action(a)
    a["status"] = "validated" if r["ok"] else "rejected"
    log_event("action_validated" if r["ok"] else "action_rejected",
              action_id=action_id, errors=r["errors"], user=user["username"])
    return {"action": a, "validation": r}


@app.post("/actions/{action_id}/approve")
def approve(action_id: str, user: dict = APPROVER):
    a = find_action(action_id)
    if a["status"] != "validated":
        raise HTTPException(409, f"Approbation impossible : statut « {a['status']} » (validation requise)")
    a["status"] = "approved"
    h = action_fingerprint(a)
    APPROVALS[action_id] = {"hash": h, "by": user["username"],
                            "at": datetime.now(timezone.utc).isoformat()}
    log_event("action_approved", action_id=action_id, user=user["username"], approval_hash=h)
    return a

@app.post("/actions/{action_id}/reject")
def reject(action_id: str, user: dict = APPROVER):
    a = find_action(action_id)
    if a["status"] not in ("proposed", "validated"):
        raise HTTPException(409, f"Rejet impossible : statut « {a['status']} »")
    a["status"] = "rejected"
    APPROVALS.pop(action_id, None)
    log_event("action_rejected_by_human", action_id=action_id, user=user["username"])
    return a

@app.post("/actions/{action_id}/execute")
def execute(action_id: str, user: dict = APPROVER):
    a = find_action(action_id)
    approval = APPROVALS.get(action_id)
    r = execute_sandbox(a, approved_hash=approval["hash"] if approval else None)
    if r["status"] != "executed":
        raise HTTPException(409, r)
    a["status"] = "executed"
    APPROVALS.pop(action_id, None)
    log_event("action_executed_by", action_id=action_id, user=user["username"])
    return {"action": a, "result": r}
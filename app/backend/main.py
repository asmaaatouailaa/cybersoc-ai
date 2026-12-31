from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm

from mock_data import ALERTS, KG, ACTIONS, INVESTIGATIONS
from response.validate import validate_action
from response.sandbox import execute_sandbox
from audit import log_event, read_events
from pydantic import ValidationError
from models import InvestigationOut
from response.validate import normalize_type
from agent_bridge import (start_investigation, resume_investigation, injection_findings,
                          agent_trajectory, AgentUnavailable)
from auth import USERS, verify_password, create_token, get_current_user, require_role
from datetime import datetime, timezone
from response.integrity import action_fingerprint
from kg_live import build_kg
from ingest import AlertIn, add_alert, DuplicateAlert, TooManyAlerts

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
INCIDENTS: dict[str, dict] = {}     # incident_id -> {"alert_id", "resumed", "recommendations"}

def _dump(obj) -> dict:
    return obj.model_dump(mode="json") if hasattr(obj, "model_dump") else dict(obj)


def maybe_resume(incident_id: str):
    """Reprend l'agent UNE SEULE FOIS, quand toutes les actions de l'incident sont décidées.
    Une action absente de `decisions` vaut « rejected » côté agent ; un 2e appel lève ValueError."""
    inc = INCIDENTS.get(incident_id)
    if not inc or inc["resumed"] or not inc["needs_resume"]:
        return None
    acts = [x for x in ACTIONS if x.get("incident_id") == incident_id]
    if any(x["status"] not in ("approved", "rejected", "executed") for x in acts):
        return None
    decisions = {x.get("agent_action_id", x["action_id"]): ("rejected" if x["status"] == "rejected" else "approved")
                 for x in acts}
    inc["resumed"] = True                                   # jamais deux appels, même en cas d'échec
    try:
        inv = resume_investigation(incident_id, decisions)
    except Exception as e:                                  # l'approbation reste valide, on journalise
        log_event("incident_resume_failed", incident_id=incident_id, error=str(e))
        return {"ok": False, "error": str(e)}
    log_event("incident_resumed", incident_id=incident_id, decisions=decisions,
              status=getattr(inv, "status", None))
    return {"ok": True}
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
ADMIN = Depends(require_role("administrateur"))


@app.post("/alerts", status_code=201)
def ingest_alert(payload: AlertIn, user: dict = ADMIN):
    try:
        alert = add_alert(ALERTS, payload)
    except DuplicateAlert:
        raise HTTPException(409, "Identifiant d'alerte déjà utilisé")
    except TooManyAlerts:
        raise HTTPException(429, "Trop d'alertes en mémoire")
    log_event("alert_ingested", alert_id=alert["alert_id"], user=user["username"])
    return alert
@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str, user: dict = ANY_ROLE):
    for a in ALERTS:
        if a["alert_id"] == alert_id: return a
    raise HTTPException(404, "Alerte inconnue")

@app.get("/kg/{alert_id}")
def get_kg(alert_id: str, user: dict = ANY_ROLE):
    # Graphe réel (Neo4j, ou son instantané hors ligne) ; le graphe fictif reste le repli.
    alert = next((a for a in ALERTS if a["alert_id"] == alert_id), None)
    live = build_kg(alert, INVESTIGATIONS.get(alert_id)) if alert else None
    return live or KG.get(alert_id, {"nodes": [], "edges": []})

@app.get("/investigations/{alert_id}")
def get_investigation(alert_id: str, user: dict = ANY_ROLE):
    inv = INVESTIGATIONS.get(alert_id)
    if not inv:
        raise HTTPException(404, "Aucune investigation pour cette alerte")
    return inv
@app.get("/investigations/{alert_id}/trajectory")
def get_trajectory(alert_id: str, user: dict = ANY_ROLE):
    inv = INVESTIGATIONS.get(alert_id)
    if not inv or not inv.get("incident_id"):
        raise HTTPException(404, "Aucune trajectoire pour cette alerte")
    try:
        t = agent_trajectory(inv["incident_id"])
    except AgentUnavailable as e:
        raise HTTPException(503, str(e))
    except Exception as e:
        log_event("trajectory_failed", incident_id=inv["incident_id"], reason=type(e).__name__)
        raise HTTPException(502, "Trajectoire indisponible")
    return {"incident_id": inv["incident_id"], **t}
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
    if a.get("incident_id"):
        maybe_resume(a["incident_id"])
    return a

@app.post("/actions/{action_id}/reject")
def reject(action_id: str, user: dict = APPROVER):
    a = find_action(action_id)
    if a["status"] not in ("proposed", "validated"):
        raise HTTPException(409, f"Rejet impossible : statut « {a['status']} »")
    a["status"] = "rejected"
    APPROVALS.pop(action_id, None)
    log_event("action_rejected_by_human", action_id=action_id, user=user["username"])
    if a.get("incident_id"):
        maybe_resume(a["incident_id"])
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
@app.post("/alerts/{alert_id}/investigate")
def investigate(alert_id: str, user: dict = ANY_ROLE):
    alert = next((a for a in ALERTS if a["alert_id"] == alert_id), None)
    if alert is None:
        raise HTTPException(404, "Alerte inconnue")
    log_event("investigation_started", alert_id=alert_id, user=user["username"])
    try:
        raw = start_investigation(alert)
    except AgentUnavailable as e:
        log_event("investigation_failed", alert_id=alert_id, reason="agent_unavailable")
        raise HTTPException(503, str(e))
    except Exception as e:
        log_event("investigation_failed", alert_id=alert_id, reason=type(e).__name__)
        raise HTTPException(502, "L'agent a échoué")
    data = _dump(raw)

    # La sortie de l'agent n'est pas fiable : on la valide avant de l'afficher ou de la stocker
    try:
        out = InvestigationOut(**data)
    except ValidationError as e:
        log_event("agent_output_rejected", alert_id=alert_id, errors=len(e.errors()))
        raise HTTPException(502, "Sortie de l'agent invalide")
    incident_id = data.get("incident_id")
    if not incident_id:
        raise HTTPException(502, "Sortie de l'agent invalide : incident_id manquant")
        # Injection de prompt : détectée par la garde de l'agent. Règle convenue : aucune réponse automatique
    # pour une alerte qui contient une injection (l'agent n'en propose pas ; ici on refuse aussi toute action reçue)
    findings = injection_findings(alert)
    if findings:
        log_event("prompt_injection_detected", alert_id=alert_id, incident_id=incident_id, findings=findings)

    # Chaque action proposée passe par la validation, avec la cible contrôlée contre l'alerte
    action_ids = []
    for proposed in data.get("proposed_actions", []):
        action = normalize_type(_dump(proposed))
        agent_id = action.get("action_id")
        # L'agent numérote ses actions par alerte (ex. ACT-A-001-1) : deux investigations de la même alerte
        # produiraient les mêmes identifiants. On préfixe par l'incident ; `agent_action_id` garde l'original,
        # utilisé seulement pour répondre à resume_investigation.
        action["agent_action_id"] = agent_id
        action["action_id"] = f"{incident_id}.{agent_id}"
        if any(x["action_id"] == action["action_id"] for x in ACTIONS):
            log_event("action_rejected", action_id=action["action_id"], incident_id=incident_id,
                      errors=["identifiant d'action en double dans l'incident"])
            continue                                  # absente de `decisions` = rejetée par l'agent
        action["incident_id"] = incident_id
        if findings:
            r = {"ok": False, "errors": ["Injection de prompt détectée : aucune action automatique"]}
        else:
            r = validate_action(action, alert=alert)
        action["status"] = "validated" if r["ok"] else "rejected"
        ACTIONS.append(action)
        action_ids.append(action["action_id"])
        log_event("action_validated" if r["ok"] else "action_rejected",
                  action_id=action["action_id"], incident_id=incident_id, errors=r["errors"])
    INCIDENTS[incident_id] = {"alert_id": alert_id, "resumed": False,
                              "needs_resume": data.get("status") == "awaiting_approval",
                              "recommendations": data.get("recommendations", [])}
    INVESTIGATIONS[alert_id] = {
        **out.model_dump(mode="json"), "incident_id": incident_id,
        "status": data.get("status"), "risk_level": data.get("risk_level"),
        "hypotheses": [str(h)[:300] for h in data.get("hypotheses", [])][:10],
        "evidence": [{"source": e.get("source"), "ref_id": e.get("ref_id"),
                      "text": str(e.get("text", ""))[:300], "score": e.get("score")}
                     for e in data.get("evidence", []) if isinstance(e, dict)][:10],
        "recommendations": [{"type": r.get("type"), "target": r.get("target"),
                             "justification": str(r.get("justification", ""))[:300]}
                            for r in data.get("recommendations", []) if isinstance(r, dict)][:10],
        "injection_findings": findings}
    log_event("investigation_done", alert_id=alert_id, incident_id=incident_id,
              verdict=out.verdict, actions=action_ids)
    maybe_resume(incident_id)            # si tout est déjà refusé par la validation, rien n'attend l'humain
    return {"investigation": INVESTIGATIONS[alert_id],
            "actions": [a for a in ACTIONS if a.get("incident_id") == incident_id],
            "recommendations": data.get("recommendations", [])}
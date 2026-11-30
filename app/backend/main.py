from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from mock_data import ALERTS, KG, ACTIONS

app = FastAPI(title="CyberSOC AI")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                   allow_methods=["*"], allow_headers=["*"])

@app.get("/alerts")
def list_alerts(): return ALERTS

@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str):
    for a in ALERTS:
        if a["alert_id"] == alert_id: return a
    raise HTTPException(404, "Alerte inconnue")

@app.get("/kg/{alert_id}")
def get_kg(alert_id: str): return KG.get(alert_id, {"nodes": [], "edges": []})

@app.get("/actions")
def list_actions(): return ACTIONS

@app.post("/actions/{action_id}/approve")
def approve(action_id: str):
    for a in ACTIONS:
        if a["action_id"] == action_id:
            a["status"] = "approved"; return a
    raise HTTPException(404, "Action inconnue")
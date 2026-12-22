"""Test manuel du pont avec le vrai agent en mode règles. À ne pas committer."""
import json, sys
sys.stdout.reconfigure(encoding="utf-8")
import agent_bridge
from mock_data import ALERTS

for alert in ALERTS:
    inv = agent_bridge.start_investigation(alert)
    d = inv.model_dump(mode="json")
    print("===", alert["alert_id"], d["status"], d["verdict"], d["risk_level"], "score:", d["risk_score"])
    print("actions :", [(a["action_id"], a["type"], a["target"]) for a in d["proposed_actions"]])
    print("recommandations :", [(r["type"], r["target"]) for r in d["recommendations"]])
    print("sources :", [(s["id"], s["trust"]) for s in d["sources"]])
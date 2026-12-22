"""Test manuel : l'alerte A-003 (injection) avec le vrai agent. À ne pas committer."""
import sys
sys.stdout.reconfigure(encoding="utf-8")
import agent_bridge
from mock_data import ALERTS

a3 = next(a for a in ALERTS if a["alert_id"] == "A-003")
print("garde de l'agent :", agent_bridge.injection_findings(a3))
d = agent_bridge.start_investigation(a3).model_dump(mode="json")
print("statut :", d["status"], "| verdict :", d["verdict"], "| risque :", d["risk_level"], "| score :", d["risk_score"])
print("actions :", [(a["type"], a["target"]) for a in d["proposed_actions"]])
print("recommandations :", [(r["type"], r["target"]) for r in d["recommendations"]])
print("hypothèses :", d["hypotheses"])
print("explication :", d["explanation"])
"""Test manuel : parcours complet avec le vrai agent (mode règles). À ne pas committer."""
import sys, tempfile, pathlib
sys.stdout.reconfigure(encoding="utf-8")
import audit
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_flow.jsonl"
audit.AUDIT_FILE.unlink(missing_ok=True)
from fastapi.testclient import TestClient
import main
from auth import create_token, USERS



c = TestClient(main.app)
H = lambda u: {"Authorization": f"Bearer {create_token(u, USERS[u]['role'])}"}

r = c.post("/alerts/A-001/investigate", headers=H("analyste1"))
print("investigate :", r.status_code)
body = r.json()
inv = body["investigation"]
print("verdict :", inv["verdict"], "| score :", inv["risk_score"], "| incident :", inv["incident_id"])
for a in body["actions"]:
    print("  action", a["action_id"], a["type"], a["target"], a["params"], "->", a["status"])

ids = [a["action_id"] for a in body["actions"] if a["status"] == "validated"]
if ids:
    print("approve", ids[0], c.post(f"/actions/{ids[0]}/approve", headers=H("approbateur1")).status_code)
    for other in ids[1:]:
        print("reject ", other, c.post(f"/actions/{other}/reject", headers=H("approbateur1")).status_code)
    print("execute", ids[0], c.post(f"/actions/{ids[0]}/execute", headers=H("approbateur1")).status_code)

print("--- audit")
for e in audit.read_events(300):
    if e["event"] in ("investigation_done", "incident_resumed", "incident_resume_failed",
                      "action_approved", "action_rejected", "sandbox_executed", "sandbox_refused"):
        print(e["event"], {k: v for k, v in e.items() if k in ("incident_id", "status", "decisions", "error", "action_id", "errors", "reason")})
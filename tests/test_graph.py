"""Script-style tests for agents/graph.py (run: python tests/test_graph.py)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.graph import build_graph, run_investigation, validate_action
from schemas.models import Action, IncidentState, Investigation

BASE = {"timestamp": "2026-12-01T10:00:00Z", "source": "sigma", "rule_id": "r-0"}

# A-001 (Botaina's mock): encoded PowerShell to an external IP -> high
HIGH = {**BASE, "alert_id": "A-001", "rule_title": "Suspicious PowerShell EncodedCommand",
        "host": "WS-014", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
        "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA..."}
# A-002 (Botaina's mock): psexec between internal hosts -> medium
MEDIUM = {**BASE, "alert_id": "A-002", "rule_title": "Admin tool executed",
          "host": "SRV-02", "src_ip": "10.0.0.2", "dst_ip": "10.0.0.9",
          "process": "psexec.exe", "command_line": "psexec SRV-09 ..."}
# Normal logon, internal only -> low
LOW = {**BASE, "alert_id": "A-003", "rule_title": "User logon",
       "host": "WS-020", "src_ip": "10.0.0.20", "dst_ip": "10.0.0.5",
       "process": "explorer.exe"}

# 1. Graph has the 4 expected nodes
nodes = set(build_graph().get_graph().nodes)
assert {"triage", "retrieve", "response", "validate_action"} <= nodes, nodes

# 2. High risk: 2 actions, true positive
inv = run_investigation(HIGH)
assert isinstance(inv, Investigation)
assert inv.risk_level == "high" and inv.verdict == "true_positive"
assert [a.type for a in inv.proposed_actions] == ["block_ip", "isolate_host"]
assert all(a.status == "proposed" for a in inv.proposed_actions)

# 3. Medium risk: needs review, no external IP -> no action
inv = run_investigation(MEDIUM)
assert inv.risk_level == "medium" and inv.verdict == "needs_review"
assert inv.proposed_actions == []

# 4. Low risk: stops after retrieve, benign
inv = run_investigation(LOW)
assert inv.risk_level == "low" and inv.verdict == "benign"
assert inv.proposed_actions == []

# 5. The retriever is injectable (the real app plugs in Soukaina's)
queries = []

def fake_retriever(query):
    queries.append(query)
    return ["T1059.001 PowerShell"]

inv = run_investigation(HIGH, retriever=fake_retriever)
assert queries and "powershell" in queries[0].lower()
assert [e.text for e in inv.evidence] == ["T1059.001 PowerShell"]
# 6. validate_action drops duplicates
act = Action(action_id="X-1", type="block_ip", target="185.220.101.5",
             justification="dup test", risk_level="high")
state = IncidentState(alert=HIGH, proposed_actions=[act, act.model_copy(update={"action_id": "X-2"})])
assert len(validate_action(state)["proposed_actions"]) == 1

# 7. Output is valid JSON for the API
assert Investigation.model_validate_json(inv.model_dump_json()) == inv

print("graph tests passed")
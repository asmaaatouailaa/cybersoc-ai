import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from response.validate import validate_action
from response.sandbox import execute_sandbox

GOOD = {"action_id": "ACT-1", "type": "isolate_host", "target": "WS-014",
        "justification": "test", "risk_level": "high"}

def test_valid_action():
    assert validate_action(GOOD)["ok"] is True

def test_missing_target():
    bad = {k: v for k, v in GOOD.items() if k != "target"}
    assert validate_action(bad)["ok"] is False

def test_sandbox():
    assert execute_sandbox(GOOD)["status"] == "executed"
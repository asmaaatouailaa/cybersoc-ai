import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import audit, tempfile, pathlib
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_test.jsonl"

from response.validate import validate_action
from response.sandbox import execute_sandbox

GOOD = {"action_id": "ACT-1", "type": "isolate_host", "target": "WS-014",
        "justification": "test", "risk_level": "high"}

def test_valid_action():
    assert validate_action(GOOD)["ok"] is True

def test_missing_target():
    bad = {k: v for k, v in GOOD.items() if k != "target"}
    assert validate_action(bad)["ok"] is False

def test_sandbox_refuses_unapproved():
    assert execute_sandbox(GOOD)["status"] == "rejected"

def test_sandbox_executes_approved():
    r = execute_sandbox({**GOOD, "status": "approved"})
    assert r["status"] == "executed" and "simulé" in r["log"]

def test_sandbox_refuses_invalid_even_if_approved():
    r = execute_sandbox({**GOOD, "status": "approved", "target": "DC-01"})
    assert r["status"] == "rejected"
def make(**kw):
    return {**GOOD, **kw}

def test_unknown_host():
    assert validate_action(make(target="PC-XYZ"))["ok"] is False

def test_protected_host():
    r = validate_action(make(target="DC-01"))
    assert r["ok"] is False and any("protégée" in e for e in r["errors"])

def test_not_in_allowlist():
    assert validate_action(make(type="delete_all"))["ok"] is False

def test_block_ip_valid():
    assert validate_action(make(type="block_ip", target="185.220.101.5"))["ok"] is True

def test_block_ip_invalid():
    assert validate_action(make(type="block_ip", target="999.1.1.1"))["ok"] is False

def test_block_ip_protected_range():
    assert validate_action(make(type="block_ip", target="10.0.255.10"))["ok"] is False

def test_command_injection():
    assert validate_action(make(target="WS-014; rm -rf /"))["ok"] is False

def test_protected_account():
    assert validate_action(make(type="disable_account", target="administrator"))["ok"] is False

def test_bad_param():
    assert validate_action(make(type="block_ip", target="185.220.101.5", params={"x": 1}))["ok"] is False    
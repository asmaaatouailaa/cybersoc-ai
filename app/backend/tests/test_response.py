import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import audit, tempfile, pathlib
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_test.jsonl"

from response.validate import validate_action
from response.sandbox import execute_sandbox
from response.validate import normalize_type
from response.integrity import action_fingerprint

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
    a = {**GOOD, "status": "approved"}
    r = execute_sandbox(a, approved_hash=action_fingerprint(a))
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
from response.validate import normalize_type

ALERT = {"alert_id": "A-001", "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14",
         "dst_ip": "185.220.101.5", "process": "powershell.exe",
         "command_line": r"powershell -enc AAA C:\Users\jdoe\AppData\Temp\evil.exe",
         "raw_log": "..."}

def test_params_equal_target_accepted():
    assert validate_action(make(type="block_ip", target="185.220.101.5",
                                params={"ip": "185.220.101.5", "duration_min": 60}))["ok"] is True
    assert validate_action(make(params={"host": "WS-014"}))["ok"] is True
    assert validate_action(make(type="disable_account", target="jdoe", params={"user": "jdoe"}))["ok"] is True

def test_params_different_from_target_rejected():
    assert validate_action(make(params={"host": "SRV-02"}))["ok"] is False

def test_block_ip_private_or_loopback_rejected():
    for ip in ["192.168.1.5", "172.16.0.9", "10.0.0.14", "127.0.0.1", "169.254.1.1"]:
        assert validate_action(make(type="block_ip", target=ip))["ok"] is False, ip

def test_gateway_protected():
    assert validate_action(make(target="GW-01"))["ok"] is False

def test_disable_user_alias():
    a = normalize_type(make(type="disable_user", target="jdoe"))
    assert a["type"] == "disable_account" and validate_action(a)["ok"] is True
    assert validate_action(make(type="disable_user", target="jdoe"))["ok"] is False

def test_recommendation_types():
    assert validate_action(make(type="reset_password_ticket", target="jdoe"))["ok"] is True
    no_target = {"action_id": "ACT-9", "type": "reset_password_ticket", "justification": "x", "risk_level": "low"}
    assert validate_action(no_target)["ok"] is False
    for t in ["create_ticket", "no_action"]:
        a = {"action_id": "ACT-9", "type": t, "justification": "x", "risk_level": "low"}
        assert validate_action(a)["ok"] is True, t

def test_recommendation_never_executed():
    a = make(type="create_ticket", target="INC-12345678", status="approved")
    assert execute_sandbox(a)["status"] == "rejected"

def test_create_ticket_params():
    base = {"action_id": "ACT-9", "type": "create_ticket", "justification": "x", "risk_level": "medium"}
    ok = {**base, "params": {"alert_id": "A-001", "summary": "PowerShell encodé", "severity": "high"}}
    assert validate_action(ok)["ok"] is True
    assert validate_action({**base, "params": {"severity": "urgent"}})["ok"] is False
    assert validate_action({**base, "params": {"summary": "x\nrm -rf"}})["ok"] is False
    assert validate_action({**base, "params": {"alert_id": "A-001; ls"}})["ok"] is False

def test_quarantine_file_path():
    q = lambda p: validate_action(make(type="quarantine_file", target=p))["ok"]
    assert q(r"C:\Users\jdoe\AppData\Temp\evil.exe") is True
    assert q("/tmp/evil.bin") is True
    assert q(r"C:\Temp\x.exe; calc") is False
    assert q(r"C:\Users\..\Windows\x.exe") is False
    assert q("a" * 300) is False

def test_alert_crosscheck_ok():
    assert validate_action(make(), ALERT)["ok"] is True
    assert validate_action(make(type="block_ip", target="185.220.101.5"), ALERT)["ok"] is True
    assert validate_action(make(type="disable_account", target="jdoe"), ALERT)["ok"] is True
    assert validate_action(make(type="quarantine_file",
                                target=r"C:\Users\jdoe\AppData\Temp\evil.exe"), ALERT)["ok"] is True

def test_alert_crosscheck_rejects_foreign_target():
    assert validate_action(make(target="SRV-02"), ALERT)["ok"] is False
    assert validate_action(make(type="block_ip", target="8.8.8.8"), ALERT)["ok"] is False
    assert validate_action(make(type="disable_account", target="backup"), ALERT)["ok"] is False
    assert validate_action(make(type="quarantine_file", target=r"C:\autre\fichier.exe"), ALERT)["ok"] is False    



def test_sandbox_refuses_without_approval_hash():
    assert execute_sandbox({**GOOD, "status": "approved"})["status"] == "rejected"

def test_sandbox_refuses_action_modified_after_approval():
    a = {**GOOD, "status": "approved"}
    h = action_fingerprint(a)
    a["target"] = "SRV-02"                     # hôte valide, mais pas celui approuvé
    r = execute_sandbox(a, approved_hash=h)
    assert r["status"] == "rejected" and "modifiée" in r["log"]

def test_sandbox_refuses_changed_params_and_risk():
    a = {**GOOD, "status": "approved", "type": "block_ip", "target": "185.220.101.5",
         "params": {"duration_min": 60}}
    h = action_fingerprint(a)
    assert execute_sandbox({**a, "params": {"duration_min": 1440}}, approved_hash=h)["status"] == "rejected"
    assert execute_sandbox({**a, "risk_level": "low"}, approved_hash=h)["status"] == "rejected"

def test_fingerprint_stable_and_sensitive():
    a = {**GOOD, "type": "block_ip", "target": "185.220.101.5",
         "params": {"duration_min": 60, "ip": "185.220.101.5"}}
    b = {**a, "params": {"ip": "185.220.101.5", "duration_min": 60}}      # ordre des clés différent
    assert action_fingerprint(a) == action_fingerprint(b)
    assert action_fingerprint({**a, "action_id": "ACT-2"}) != action_fingerprint(a)
    assert action_fingerprint({**a, "status": "approved"}) == action_fingerprint(a)   # le statut n'en fait pas partie
    
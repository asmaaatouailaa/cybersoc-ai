"""Tests for agents/actions.py (W4/W5): Lina's 7 action rules + team risk mapping.

Script-style like the other tests: run with `python tests/test_actions.py`.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # project root

from agents.actions import Recommendation, build_action, extract_file_path, risk_from_verdict, risk_score  # noqa: E402
from schemas.models import Action, Alert  # noqa: E402

BASE = {
    "alert_id": "A-T02", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}


def alert(**changes):
    return Alert.model_validate({**BASE, **changes})


def build(name, a=None, **kw):
    kw.setdefault("risk_level", "high")
    kw.setdefault("justification", "test")
    return build_action(name, a or alert(), **kw)


passed = 0

# --- risk mapping ---
assert risk_from_verdict("benign") == "low"
assert risk_from_verdict("false_positive", "high") == "low"
assert risk_from_verdict("true_positive", "critical") == "critical"
assert risk_from_verdict("true_positive", "low") == "medium"  # a TP is never low
assert risk_from_verdict("needs_review") == "medium"
passed += 1

assert risk_score("low") == 16 and risk_score("critical") == 95
assert risk_score("high", 0.0) == 67 and risk_score("high", 1.0) == 89
assert risk_score("unknown") is None
passed += 1

# --- block_ip ---
a = build("block_ip")
assert isinstance(a, Action) and a.type == "block_ip" and a.target == "185.220.101.5"
r = build("block_ip", alert(dst_ip="192.168.1.10", src_ip="10.0.0.14"))
assert isinstance(r, Recommendation) and r.type == "create_ticket"  # no external IP
passed += 1

# --- isolate_host ---
a = build("isolate_host")
assert isinstance(a, Action) and a.target == "WS-014"
r = build("isolate_host", alert(host="DC-01"))
assert isinstance(r, Recommendation) and r.type == "create_ticket"  # domain controller
r = build("isolate_host", known_hosts={"WS-001"})
assert r.type == "create_ticket"  # not in the inventory
passed += 1

# --- disable_user -> disable_account ---
a = build("disable_user")
assert isinstance(a, Action) and a.type == "disable_account" and a.target == "jdoe"
r = build("disable_user", alert(user="Administrator"))
assert isinstance(r, Recommendation) and r.type == "create_ticket"  # admin account
passed += 1

# --- recommendations only ---
r = build("reset_password_ticket")
assert isinstance(r, Recommendation) and r.target == "jdoe"
r = build("quarantine_file", alert(command_line=r"C:\Users\jdoe\AppData\Local\Temp\evil.exe -silent"))
assert r.type == "quarantine_file" and r.target.endswith("evil.exe")
assert build("quarantine_file").type == "create_ticket"  # no path in the alert
assert extract_file_path(alert(process=r"C:\Windows\System32\cmd.exe")) == r"C:\Windows\System32\cmd.exe"
passed += 1

# --- no_action / create_ticket / unknown ---
assert build("no_action", verdict="benign").type == "no_action"
assert build("no_action", verdict="true_positive").type == "create_ticket"  # TP never no_action
assert build("create_ticket").type == "create_ticket"
r = build("delete_everything")  # hallucinated name
assert r.type == "create_ticket" and r.params["fallback_from"] == "delete_everything"
passed += 1

print(f"actions tests passed ({passed}/7)")

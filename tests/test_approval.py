"""Human-approval interrupt tests (W2, issue #8). Run: python tests/test_approval.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents.graph import resume_investigation, run_investigation  # noqa: E402

HIGH = {
    "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}
LOW = {**HIGH, "alert_id": "A-002", "rule_title": "User logon", "process": "explorer.exe",
       "command_line": "explorer.exe", "dst_ip": "10.0.0.20"}


def expect_value_error(func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_pauses_on_high_risk():
    inv = run_investigation(HIGH)
    assert inv.status == "awaiting_approval", inv.status
    assert [a.type for a in inv.proposed_actions] == ["block_ip", "isolate_host"]
    assert all(a.status == "proposed" for a in inv.proposed_actions)


def test_low_risk_does_not_pause():
    inv = run_investigation(LOW)
    assert inv.status == "closed" and inv.proposed_actions == []


def test_resume_applies_decisions():
    inv = run_investigation(HIGH)
    block, isolate = inv.proposed_actions
    done = resume_investigation(inv.incident_id,
                                {block.action_id: "approved", isolate.action_id: "rejected"})
    assert done.status == "closed"
    assert [a.status for a in done.proposed_actions] == ["approved", "rejected"]


def test_missing_decision_is_rejected():
    inv = run_investigation(HIGH)
    first = inv.proposed_actions[0].action_id
    done = resume_investigation(inv.incident_id, {first: "approved"})
    assert [a.status for a in done.proposed_actions] == ["approved", "rejected"]


def test_bad_input_and_double_resume_fail():
    inv = run_investigation(HIGH)
    aid = inv.proposed_actions[0].action_id
    expect_value_error(resume_investigation, inv.incident_id, {aid: "maybe"})
    expect_value_error(resume_investigation, inv.incident_id, {"ACT-unknown": "approved"})
    resume_investigation(inv.incident_id, {aid: "approved"})
    expect_value_error(resume_investigation, inv.incident_id, {aid: "approved"})
    expect_value_error(resume_investigation, "INC-doesnotexist", {})


if __name__ == "__main__":
    test_pauses_on_high_risk()
    test_low_risk_does_not_pause()
    test_resume_applies_decisions()
    test_missing_decision_is_rejected()
    test_bad_input_and_double_resume_fail()
    print("approval tests passed (5/5)")
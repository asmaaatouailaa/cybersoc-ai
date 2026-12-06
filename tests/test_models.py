"""Script-style tests for schemas/models.py (run: python tests/test_models.py)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pydantic import ValidationError

from schemas.models import Action, Alert, IncidentState, Investigation

# Alert A-001 copied from Botaina's app/backend/mock_data.py
ALERT = {
    "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...", "raw_log": "...",
}

# Action ACT-2 from the same file (contract 4)
ACTION = {
    "action_id": "ACT-2", "type": "block_ip", "target": "185.220.101.5",
    "params": {"duration_min": 60}, "justification": "IP de destination suspecte",
    "risk_level": "medium", "status": "proposed",
}


def must_fail(model, data, reason):
    try:
        model(**data)
    except ValidationError:
        return
    raise AssertionError(f"should have been rejected: {reason}")


# 1. Botaina's real formats are accepted
alert = Alert(**ALERT)
action = Action(**ACTION)
assert str(alert.src_ip) == "10.0.0.14"
assert action.params["duration_min"] == 60

# 2. Bad values are rejected
must_fail(Alert, {**ALERT, "src_ip": "999.1.1.1"}, "invalid IP")
must_fail(Alert, {**ALERT, "unknown_field": 1}, "unknown field (extra=forbid)")
must_fail(Alert, {k: v for k, v in ALERT.items() if k != "alert_id"}, "missing alert_id")
must_fail(Action, {**ACTION, "type": "rm_rf"}, "action type not allowed")
must_fail(Action, {**ACTION, "justification": ""}, "empty justification")
must_fail(Action, {**ACTION, "risk_level": "extreme"}, "bad risk level")

# 3. Investigation carries contract-4 actions
inv = Investigation(
    incident_id="INC-001", alert_id="A-001", verdict="true_positive",
    summary="Encoded PowerShell beaconing to a Tor exit node",
    risk_level="high", proposed_actions=[ACTION],
)
assert isinstance(inv.proposed_actions[0], Action)
must_fail(Investigation, {**inv.model_dump(), "verdict": "vrai positif"}, "verdict must be English")

# 4. JSON round-trip (what the API will send/receive)
assert Investigation.model_validate_json(inv.model_dump_json()) == inv

# 5. IncidentState: defaults + update like a LangGraph node would
state = IncidentState(alert=ALERT)
assert state.risk == "unknown" and state.proposed_actions == []
state = state.model_copy(update={"risk": "high", "evidence": ["beacon to 185.220.101.5"]})
assert state.risk == "high"

print("models tests passed")
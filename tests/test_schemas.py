"""Schema checks for IncidentState (W1). Run: python tests/test_schemas.py"""
from typing import get_args, get_type_hints

from schemas.incident import Alert, IncidentState

EXPECTED_FIELDS = {
    "alert", "context", "hypotheses", "evidence",
    "risk", "proposed_actions", "approvals", "audit_ids",
}
RISK_LEVELS = {"unknown", "low", "medium", "high", "critical"}
LIST_FIELDS = ("hypotheses", "evidence", "proposed_actions", "approvals", "audit_ids")

# 1. The schema itself has not changed without the team noticing
hints = get_type_hints(IncidentState)
assert set(hints) == EXPECTED_FIELDS, f"IncidentState fields changed: {sorted(hints)}"
assert set(get_args(hints["risk"])) == RISK_LEVELS, f"risk levels changed: {hints['risk']}"
assert set(get_type_hints(Alert)) == {"user", "failed_logins", "successful_login"}


# 2. A helper that checks a real state object (TypedDict does not check at runtime)
def check_state(state):
    missing = EXPECTED_FIELDS - state.keys()
    assert not missing, f"missing fields: {missing}"
    assert state["risk"] in RISK_LEVELS, f"bad risk: {state['risk']}"
    assert isinstance(state["context"], dict), "context must be a dict"
    for field in LIST_FIELDS:
        value = state[field]
        assert isinstance(value, list), f"{field} must be a list"
        assert all(isinstance(x, str) for x in value), f"{field} must contain strings"


# 3. A valid state passes
valid = IncidentState(
    alert=Alert(user="jdoe", failed_logins=7, successful_login=True),
    context={}, hypotheses=[], evidence=[], risk="unknown",
    proposed_actions=[], approvals=[], audit_ids=[],
)
check_state(valid)

# 4. A bad risk value is rejected
try:
    check_state({**valid, "risk": "very-high"})
except AssertionError:
    pass
else:
    raise SystemExit("FAIL: a bad risk value was accepted")

# 5. A missing field is rejected
try:
    check_state({k: v for k, v in valid.items() if k != "evidence"})
except AssertionError:
    pass
else:
    raise SystemExit("FAIL: a state without 'evidence' was accepted")

print("schema tests passed")
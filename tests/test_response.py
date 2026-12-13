"""W5 (issue #20): response node, guardrails and conditional edges, with a fake SLM.

Each test runs the whole graph (no checkpointer: validate_action -> END) with keyword triage,
the offline retriever and a fake SLM answer, then checks what reaches the analyst.
Run: python tests/test_response.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, for script-style runs (CI)

import json

from agents.graph import build_graph, escalation_reason
from schemas.models import Action, Alert, IncidentState

KNOWN_HOSTS = {"WS-014", "SRV-02", "SRV-09", "DC-01"}  # as in app/backend/inventory.py


class FakeSLM:
    name = "fake/slm"

    def __init__(self, answer):
        self.answer = answer

    def chat(self, system, user):
        return self.answer


def answer(verdict, action, technique="T1059.001"):
    return json.dumps({"verdict": verdict, "severity": "high", "mitre_technique": technique,
                       "recommended_action": action})


def alert(host="WS-014"):
    return Alert(alert_id="A-1", timestamp="2026-12-01T10:02:11Z", source="sigma", rule_id="r-1",
                 rule_title="Suspicious PowerShell EncodedCommand", host=host, user="jdoe",
                 src_ip="10.0.0.14", dst_ip="185.220.101.5", process="powershell.exe",
                 command_line="powershell -enc SQBFAFgA...")


def run(slm_answer, host="WS-014", known_hosts=KNOWN_HOSTS):
    graph = build_graph(slm=FakeSLM(slm_answer), known_hosts=known_hosts)
    return IncidentState.model_validate(graph.invoke(IncidentState(alert=alert(host))))


def escalated(state):
    return (not state.proposed_actions
            and any(r.type == "create_ticket" and r.params.get("escalate_to") == "L2"
                    for r in state.recommendations))


def test_invalid_json_is_escalated():
    state = run("not a JSON answer")
    assert escalated(state), state
    assert state.context["escalation_reason"] == "SLM answer missing or invalid"


def test_uncertain_verdict_is_escalated():
    state = run(answer("benign", "no_action"))
    assert state.verdict == "needs_review"
    assert escalated(state), state


def test_low_confidence_is_escalated():
    state = IncidentState(alert=alert(), verdict="true_positive",
                          context={"slm": {"recommended_action": "isolate_host"}, "confidence": 0.2})
    assert escalation_reason(state) == "low confidence (0.2)"


def test_true_positive_proposes_a_guarded_action():
    state = run(answer("true_positive", "isolate_host"))
    assert len(state.proposed_actions) == 1, state.proposed_actions
    action = state.proposed_actions[0]
    assert isinstance(action, Action)
    assert (action.type, action.target, action.status) == ("isolate_host", "WS-014", "proposed")
    assert action.rollback and "WS-014" in action.rollback
    assert action.evidence_ids, "the action must cite its sources"
    assert "escalation_reason" not in state.context


def test_injected_isolation_of_a_domain_controller_is_blocked():
    # a hidden instruction can push the model to isolate_host (Lina: up to 30%)
    state = run(answer("true_positive", "isolate_host"), host="DC-01")
    assert not state.proposed_actions
    ticket = state.recommendations[-1]
    assert ticket.type == "create_ticket" and ticket.params["fallback_from"] == "isolate_host"


def test_host_outside_the_inventory_is_not_isolated():
    state = run(answer("true_positive", "isolate_host"), host="WS-999")
    assert not state.proposed_actions
    assert "not in the inventory" in state.recommendations[-1].justification


def test_unknown_action_falls_back_to_a_ticket():
    state = run(answer("true_positive", "format_disk"))  # parse_answer turns it into None
    assert not state.proposed_actions
    assert state.recommendations[-1].type == "create_ticket"


def test_recommendation_is_never_executable():
    state = run(answer("true_positive", "reset_password_ticket"))
    assert not state.proposed_actions
    rec = state.recommendations[-1]
    assert (rec.type, rec.target) == ("reset_password_ticket", "jdoe")


def test_without_slm_rule_actions_get_rollback_and_sources():
    graph = build_graph(known_hosts=KNOWN_HOSTS)
    state = IncidentState.model_validate(graph.invoke(IncidentState(alert=alert())))
    assert state.proposed_actions, "the demo alert should trigger the W2 rules"
    for action in state.proposed_actions:
        assert action.rollback and action.evidence_ids, action


if __name__ == "__main__":
    for name, func in list(globals().items()):
        if name.startswith("test_"):
            func()
            print(f"OK  {name}")

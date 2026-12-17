"""Risk consistency tests (W7 follow-up of docs/llmops_report.md).

The triage risk is only a first guess from a small model. Once the SLM confirms a true
positive, the incident risk and the risk of the proposed action are never below medium
(team rule, agents/actions.py risk_from_verdict). Higher triage risks are kept.

Run: python tests/test_risk_consistency.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents.graph import build_graph  # noqa: E402
from agents.investigate import make_investigate  # noqa: E402
from schemas.models import Alert, IncidentState  # noqa: E402

ALERT = {
    "alert_id": "A-200", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-400", "rule_title": "Process Memory Dump Via Comsvcs.DLL", "host": "WS-020",
    "user": "jdoe", "process": "rundll32.exe",
    "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll MiniDump 624 C:\\temp\\out.dmp full",
}
SLM_TP = ('{"verdict": "true_positive", "severity": "high", '
          '"mitre_technique": "T1003.001", "recommended_action": "isolate_host"}')


class FakeLLM:
    def __init__(self, answer: str, name: str = "fake-slm"):
        self.answer, self.name = answer, name

    def chat(self, system: str, user: str) -> str:
        return self.answer


def _investigate(risk: str) -> dict:
    state = IncidentState(alert=Alert.model_validate(ALERT), risk=risk)
    return make_investigate(FakeLLM(SLM_TP))(state)


def test_true_positive_raises_low_and_unknown_risk_to_medium():
    assert _investigate("low")["risk"] == "medium"
    assert _investigate("unknown")["risk"] == "medium"


def test_true_positive_keeps_a_higher_triage_risk():
    for risk in ("medium", "high", "critical"):
        assert _investigate(risk).get("risk", risk) == risk


def test_proposed_action_never_carries_low_risk_on_a_true_positive():
    graph = build_graph(llm=None, slm=FakeLLM(SLM_TP), rag=None, known_hosts={"WS-020"})
    final = None
    for mode, chunk in graph.stream(IncidentState(alert=Alert.model_validate(ALERT)),
                                    {"configurable": {}}, stream_mode=["updates", "values"]):
        if mode == "values":
            final = chunk
    state = IncidentState.model_validate(final)
    assert state.risk in ("medium", "high", "critical")
    assert state.proposed_actions
    assert all(a.risk_level in ("medium", "high", "critical") for a in state.proposed_actions)


if __name__ == "__main__":
    tests = [obj for name, obj in list(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
    print(f"risk consistency tests passed ({len(tests)}/{len(tests)})")

"""LLM triage agent tests with a fake model (W3, issue #12). Run: python tests/test_triage_llm.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents.graph import make_route_after_retrieve, run_investigation  # noqa: E402
from agents.llm import OllamaLLM  # noqa: E402
from agents.triage_llm import load_prompt, render_prompt, triage_alert  # noqa: E402
from schemas.models import Alert, IncidentState  # noqa: E402

HIGH = {
    "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": None, "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}
LOW = {**HIGH, "alert_id": "A-002", "rule_title": "User logon", "process": "explorer.exe",
       "command_line": "explorer.exe", "dst_ip": "10.0.0.20"}

GOOD = ('{"alert_id": "WRONG", "priority": "P1", "risk_level": "critical", '
        '"hits": ["powershell -enc"], "external_dst": false, '
        '"reasons": ["Encoded PowerShell", "Public destination IP"]}')


class FakeLLM:
    name = "fake"

    def __init__(self, answer: str):
        self.answer, self.calls = answer, []

    def chat(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.answer


def test_prompt_renders_alert_fields():
    system, user = render_prompt(Alert.model_validate(HIGH), load_prompt())
    assert "SOC" in system
    assert "powershell -enc" in user and "WS-014" in user
    assert "User: n/a" in user  # None fields become n/a


def test_good_answer_is_validated_and_corrected():
    fake = FakeLLM(GOOD)
    result, source = triage_alert(Alert.model_validate(HIGH), fake)
    assert source == "fake" and len(fake.calls) == 1
    assert result.risk_level == "critical" and result.priority == "P1"
    assert result.alert_id == "A-001"     # model said "WRONG"
    assert result.external_dst is True     # model said false, dst_ip is public


def test_fenced_and_badly_cased_answer_is_accepted():
    raw = '```json\n{"priority": "p2", "risk_level": "High", "hits": [], "reasons": ["x"], "extra": 1}\n```'
    result, source = triage_alert(Alert.model_validate(HIGH), FakeLLM(raw))
    assert source == "fake" and result.risk_level == "high" and result.priority == "P2"


def test_bad_answers_fall_back_to_rules():
    for raw in ("I think it is bad.", '{"priority": "P9", "risk_level": "banana"}', "[1, 2]"):
        result, source = triage_alert(Alert.model_validate(HIGH), FakeLLM(raw))
        assert source == "rules (fallback)", (raw, source)
        assert result.risk_level == "high"
        assert result.reasons[-1].startswith("LLM fallback")


def test_unreachable_ollama_falls_back():
    offline = OllamaLLM(base_url="http://127.0.0.1:9", timeout=3)
    result, source = triage_alert(Alert.model_validate(LOW), offline)
    # a failed LLM triage is never "low": the alert is investigated, not closed
    assert source == "rules (fallback)" and result.risk_level == "medium"


def test_string_hits_and_reasons_are_turned_into_lists():
    raw = '{"priority": "P2", "risk_level": "medium", "hits": "regsvr32.exe, /i:http", "reasons": "Remote script"}'
    result, source = triage_alert(Alert.model_validate(LOW), FakeLLM(raw))
    assert source == "fake" and result.risk_level == "medium"
    assert "regsvr32.exe" in result.hits and result.reasons[0] == "Remote script"


def test_graph_uses_the_llm():
    inv = run_investigation(HIGH, llm=FakeLLM(GOOD))
    assert inv.risk_level == "critical" and inv.status == "awaiting_approval"
    assert "Encoded PowerShell" in inv.hypotheses
    low = run_investigation(LOW, llm=FakeLLM('{"priority": "P4", "risk_level": "low", "reasons": ["benign"]}'))
    assert low.status == "closed" and low.proposed_actions == []


def test_low_triage_is_still_investigated_with_an_slm():
    state = IncidentState(alert=Alert.model_validate(LOW), risk="low")
    assert make_route_after_retrieve(None)(state) == "end"  # rules only: closed as before
    # with an SLM, a "low" triage cannot close the alert on its own (W6, CS-0084)
    assert make_route_after_retrieve(FakeLLM("{}"))(state) == "investigate"


if __name__ == "__main__":
    test_prompt_renders_alert_fields()
    test_good_answer_is_validated_and_corrected()
    test_fenced_and_badly_cased_answer_is_accepted()
    test_bad_answers_fall_back_to_rules()
    test_unreachable_ollama_falls_back()
    test_string_hits_and_reasons_are_turned_into_lists()
    test_graph_uses_the_llm()
    test_low_triage_is_still_investigated_with_an_slm()
    print("triage LLM tests passed (8/8)")

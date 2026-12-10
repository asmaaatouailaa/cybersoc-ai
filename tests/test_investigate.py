"""Checks for agents/investigate.py (W4). Run: python tests/test_investigate.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, for script-style runs (CI)

import json

from agents.investigate import confidence, make_investigate
from agents.llm import LLMError
from schemas.models import Alert, Evidence, IncidentState

ALERT = Alert(alert_id="A-1", timestamp="2026-12-01T10:02:11Z", source="sigma", rule_id="r-1",
              rule_title="Suspicious PowerShell EncodedCommand", host="WS-014",
              process="powershell.exe", command_line="powershell -enc SQBF")


class FakeSLM:
    name = "fake/slm"

    def __init__(self, answer):
        self.answer = answer

    def chat(self, system, user):
        assert system == ""  # training setup: no system message
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class FakeRetriever:
    def technique_profile(self, tid, limit=10):
        if tid not in ("T1059.001", "T1218.011"):
            raise KeyError(tid)
        return {"id": tid, "name": "PowerShell", "tactics": ["execution"],
                "description": "Adversaries may abuse PowerShell commands and scripts."}


class FakeRag:
    retriever = FakeRetriever()


def answer(verdict, technique):
    return json.dumps({"verdict": verdict, "severity": "high", "mitre_technique": technique,
                       "recommended_action": "isolate_host"})


def run(slm, rag=None, evidence=()):
    state = IncidentState(alert=ALERT, risk="high", evidence=list(evidence))
    return make_investigate(slm, rag)(state)


def test_no_slm_is_a_no_op():
    assert run(None) == {}


def test_verified_technique_also_found_by_rag():
    rag_hit = Evidence(source="technique", ref_id="T1059", text="Command and Scripting Interpreter")
    out = run(FakeSLM(answer("true_positive", "T1059.001")), FakeRag(), [rag_hit])
    assert out["verdict"] == "true_positive"
    assert out["context"]["technique_verified"] is True
    assert out["context"]["technique_in_rag"] is True
    assert out["context"]["confidence"] == 0.9
    assert any(e.source == "technique_profile" and e.ref_id == "T1059.001" for e in out["evidence"])


def test_invented_technique_is_dropped():
    out = run(FakeSLM(answer("true_positive", "T9999")), FakeRag())
    assert out["context"]["slm"]["mitre_technique"] == "NONE"
    assert out["context"]["confidence"] == 0.2
    assert not any(e.source == "technique_profile" for e in out["evidence"])
    assert any("invented ID" in h for h in out["hypotheses"])


def test_slm_never_closes_an_alert():
    assert run(FakeSLM(answer("benign", "NONE")))["verdict"] == "needs_review"


def test_unreachable_slm_is_fail_safe():
    out = run(FakeSLM(LLMError("connection refused")))
    assert out["verdict"] == "needs_review" and out["context"]["slm"] is None


def test_confidence_levels():
    assert confidence(None, False) == 0.5
    assert confidence(True, False) == 0.7
    assert confidence(True, True) == 0.9
    assert confidence(False, True) == 0.2

def test_disagreement_with_rag_sources_is_reported():
    rules = [Evidence(source="sigma_rule", ref_id=f"rule-{i}", score=0.79,
                      text="Sigma rule: Suspicious Encoded PowerShell. ATT&CK: T1059.001. Level: high.")
             for i in range(4)]
    out = run(FakeSLM(answer("true_positive", "T1218.011")), FakeRag(), rules)
    assert out["context"]["technique_verified"] is True  # the ID exists in ATT&CK...
    assert out["context"]["technique_in_rag"] is False   # ...but the sources disagree
    assert out["context"]["rag_technique"] == "T1059.001"
    assert out["context"]["confidence"] == 0.7
    assert any("RAG sources point to T1059.001 (4/4 sources)" in h for h in out["hypotheses"])
def test_needs_review_is_never_below_medium():
    state = IncidentState(alert=ALERT, risk="unknown")
    out = make_investigate(FakeSLM(answer("benign", "NONE")))(state)
    assert out["verdict"] == "needs_review" and out["risk"] == "medium"
if __name__ == "__main__":
    for name, func in list(globals().items()):
        if name.startswith("test_"):
            func()
            print(f"OK  {name}")
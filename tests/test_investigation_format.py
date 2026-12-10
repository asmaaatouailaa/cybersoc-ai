"""Investigation in Botaina's format (W4). Run: python tests/test_investigation_format.py"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, for script-style runs (CI)
os.environ["CYBERSOC_TRACING"] = "0"  # no Langfuse in tests, as in CI 
from pydantic import ValidationError

from agents.graph import run_investigation
from schemas.models import Source

DEMO = {
    "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}


def test_investigation_has_botaina_fields():
    inv = run_investigation(DEMO)
    assert inv.verdict == "true_positive" and inv.risk_level == "high"
    assert 67 <= inv.risk_score <= 89  # high range agreed with Botaina
    assert inv.explanation.startswith("Likely true positive.")
    assert inv.sources and all(s.trust == "untrusted" for s in inv.sources)
    assert all(0 <= s.score <= 1 for s in inv.sources)
    payload = inv.model_dump(mode="json")
    assert {"alert_id", "verdict", "risk_score", "explanation", "sources"} <= payload.keys()


def test_bad_trust_value_is_rejected_on_our_side():
    for bad in ("high", "medium", 0.9):
        try:
            Source(id="T1059.001", type="technique", score=0.8, trust=bad)
        except ValidationError:
            continue
        raise AssertionError(f"trust={bad!r} should be rejected")


def test_score_must_stay_between_0_and_1():
    try:
        Source(id="rule-1", type="sigma_rule", score=1.5)
    except ValidationError:
        return
    raise AssertionError("score=1.5 should be rejected")


if __name__ == "__main__":
    for name, func in list(globals().items()):
        if name.startswith("test_"):
            func()
            print(f"OK  {name}")
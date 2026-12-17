import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from pydantic import ValidationError
from models import InvestigationOut

BASE = {"alert_id": "A-001", "verdict": "needs_review", "risk_score": 50,
        "explanation": "revue manuelle requise", "sources": []}

def test_verdict_needs_review():
    assert InvestigationOut(**BASE).verdict == "needs_review"

def test_unknown_verdict_rejected():
    with pytest.raises(ValidationError):
        InvestigationOut(**{**BASE, "verdict": "closed"})

def test_trust_must_be_trusted_or_untrusted():
    bad = {**BASE, "sources": [{"id": "x", "type": "attack", "score": 0.8, "trust": "high"}]}
    with pytest.raises(ValidationError):
        InvestigationOut(**bad)

def test_risk_score_bounds():
    with pytest.raises(ValidationError):
        InvestigationOut(**{**BASE, "risk_score": 150})
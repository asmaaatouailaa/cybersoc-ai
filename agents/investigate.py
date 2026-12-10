"""Investigation agent for CyberSOC AI (W4).

Asks Lina's fine-tuned SLM (cybersoc-slm-nf4) for a verdict, an ATT&CK technique and an
action, with the exact training prompt (agents/slm_prompt.py). The model's known limits
(docs/endpoint.md) decide how its answer is used:
- it never predicts false_positive, so its answer never closes an alert: anything other
  than true_positive becomes needs_review;
- its severity is unreliable (accuracy 0.45), so the risk level stays computed by code;
- an invalid or unreachable answer falls back to needs_review (fail safe).
"""

from agents.llm import LLM, LLMError
from agents.slm_prompt import build_prompt, parse_answer
from schemas.models import Evidence, IncidentState

SLM_MODEL = "cybersoc-slm-nf4"


def investigate_alert(state: IncidentState, slm: LLM) -> tuple[dict | None, str, str]:
    """Return (parsed SLM answer or None, verdict for the incident, note for the analyst)."""
    try:
        answer = parse_answer(slm.chat("", build_prompt(state.alert)))
    except LLMError as exc:
        return None, "needs_review", f"SLM unavailable, manual review needed: {exc}"
    if answer is None:
        return None, "needs_review", "SLM answer unusable (invalid JSON), manual review needed"
    verdict = "true_positive" if answer["verdict"] == "true_positive" else "needs_review"
    note = (f"SLM: verdict {answer['verdict']}, technique {answer['mitre_technique']}, "
            f"suggested action {answer['recommended_action']}")
    return answer, verdict, note


def make_investigate(slm: LLM | None):
    def investigate(state: IncidentState) -> dict:
        if slm is None:  # CI / tests: no model, the rule-based verdict is kept
            return {}
        answer, verdict, note = investigate_alert(state, slm)
        update = {"verdict": verdict, "hypotheses": [*state.hypotheses, note],
                  "context": {**state.context, "slm": answer, "slm_model": slm.name}}
        if answer is not None:
            technique = answer["mitre_technique"]
            update["evidence"] = [*state.evidence, Evidence(
                source="slm", ref_id=None if technique == "NONE" else technique, text=note)]
        return update
    return investigate
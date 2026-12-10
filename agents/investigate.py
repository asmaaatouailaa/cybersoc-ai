"""Investigation agent for CyberSOC AI (W4).

Asks Lina's fine-tuned SLM (cybersoc-slm-nf4) for a verdict, an ATT&CK technique and an
action, with the exact training prompt (agents/slm_prompt.py), then checks the technique
against Soukaina's knowledge graph (Retriever.technique_profile). The model's known limits
(docs/endpoint.md) decide how its answer is used:
- it never predicts false_positive, so its answer never closes an alert: anything other
  than true_positive becomes needs_review;
- its severity is unreliable (accuracy 0.45), so the risk level stays computed by code;
- it invents some ATT&CK IDs, so a technique unknown to the graph is dropped;
- an invalid or unreachable answer falls back to needs_review (fail safe).
"""

from agents.llm import LLM, LLMError
from agents.slm_prompt import build_prompt, parse_answer
from schemas.models import Evidence, IncidentState

SLM_MODEL = "cybersoc-slm-nf4"
PROFILE_CHARS = 400


def _parent(technique: str) -> str:
    return technique.split(".")[0]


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


def check_technique(technique: str, rag, evidence: list[Evidence]
                    ) -> tuple[dict | None, bool | None, bool]:
    """Return (profile, known to the graph? (None = not checked), same family in RAG top-k?)."""
    rag_ids = {_parent(e.ref_id) for e in evidence if e.ref_id and e.ref_id.startswith("T")}
    in_rag = _parent(technique) in rag_ids
    if rag is None:
        return None, None, in_rag
    try:
        return rag.retriever.technique_profile(technique, limit=3), True, in_rag
    except KeyError:
        return None, False, in_rag
    except Exception:  # noqa: BLE001 - index or graph down must never break the investigation
        return None, None, in_rag


def confidence(verified: bool | None, in_rag: bool) -> float:
    """Heuristic confidence in the SLM answer, used by risk_score() inside the risk level."""
    if verified is False:
        return 0.2
    return round(0.5 + (0.2 if verified else 0.0) + (0.2 if in_rag else 0.0), 2)


def make_investigate(slm: LLM | None, rag=None):
    def investigate(state: IncidentState) -> dict:
        if slm is None:  # CI / tests: no model, the rule-based verdict is kept
            return {}
        answer, verdict, note = investigate_alert(state, slm)
        context = {**state.context, "slm": answer, "slm_model": slm.name}
        update = {"verdict": verdict, "hypotheses": [*state.hypotheses, note], "context": context}
        if answer is None:
            return update
        technique = answer["mitre_technique"]
        profile, verified, in_rag = None, None, False
        if technique != "NONE":
            profile, verified, in_rag = check_technique(technique, rag, state.evidence)
        if verified is False:
            update["hypotheses"].append(
                f"SLM technique {technique} is not in ATT&CK (invented ID): ignored")
            answer = {**answer, "mitre_technique": "NONE"}
        kept = answer["mitre_technique"]
        evidence = [*state.evidence,
                    Evidence(source="slm", ref_id=None if kept == "NONE" else kept, text=note)]
        if profile:
            tactics = ", ".join(profile.get("tactics") or []) or "no tactic"
            text = f"{profile['id']} {profile.get('name', '')} ({tactics}): {profile.get('description', '')}"
            evidence.append(Evidence(source="technique_profile", ref_id=profile["id"],
                                     text=text[:PROFILE_CHARS]))
        context.update({"slm": answer, "technique_profile": profile,
                        "technique_verified": verified, "technique_in_rag": in_rag,
                        "confidence": confidence(verified, in_rag)})
        update["evidence"] = evidence
        return update
    return investigate
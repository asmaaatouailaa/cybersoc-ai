"""Investigation agent for CyberSOC AI (W4).

Asks Lina's fine-tuned SLM (cybersoc-slm-adv, trained against hidden instructions) for a
verdict, an ATT&CK technique and an action, with the exact training prompt
(agents/slm_prompt.py), then checks the technique
against Soukaina's knowledge graph (Retriever.technique_profile) and against the techniques
cited by the retrieved sources. The model's known limits (docs/endpoint.md) decide how its
answer is used:
- it never predicts false_positive, so its answer never closes an alert: anything other
  than true_positive becomes needs_review;
- its severity is unreliable (accuracy 0.45), so the risk level stays computed by code;
  a confirmed true positive is never below medium, whatever the triage said;
- it invents some ATT&CK IDs, so a technique unknown to the graph is dropped;
- its exact technique is right only ~3% of the time, so a disagreement with the retrieved
  sources is reported to the analyst and lowers the confidence;
- an invalid or unreachable answer falls back to needs_review (fail safe).

Security (W7, prompt injection + excessive agency): the alert fields are attacker-controlled.
If the injection guard (agents/guard.py) finds instruction-like text in the alert, no
automatic response is proposed: the suggested action becomes create_ticket, the risk is
raised to at least high and the analyst is told why. An injection can only raise the risk.
"""

import os
import re
from collections import Counter

from agents.guard import RANK, scan_alert
from agents.llm import LLM, LLMError
from agents.slm_prompt import build_prompt, parse_answer
from schemas.models import Evidence, IncidentState

SLM_MODEL = os.environ.get("CYBERSOC_SLM_MODEL", "cybersoc-slm-adv")  # fallback: cybersoc-slm-nf4
PROFILE_CHARS = 400
TECHNIQUE_IN_TEXT = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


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


def rag_techniques(evidence: list[Evidence]) -> tuple[Counter, int]:
    """ATT&CK IDs cited by the retrieved sources, counted once per source.

    Uses the ref_id of technique sources and the "ATT&CK: T..." part of Sigma rule texts.
    Returns (counts, number of retrieved sources).
    """
    counts, sources = Counter(), 0
    for item in evidence:
        if item.source in ("slm", "technique_profile"):
            continue
        sources += 1
        ids = set(TECHNIQUE_IN_TEXT.findall(item.text))
        if item.ref_id and TECHNIQUE_IN_TEXT.fullmatch(item.ref_id):
            ids.add(item.ref_id)
        counts.update(ids)
    return counts, sources


def check_technique(technique: str, rag, evidence: list[Evidence]
                    ) -> tuple[dict | None, bool | None, bool]:
    """Return (profile, known to the graph? (None = not checked), same family in RAG top-k?)."""
    counts, _ = rag_techniques(evidence)
    in_rag = _parent(technique) in {_parent(t) for t in counts}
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


def apply_injection_policy(answer: dict | None, risk: str, findings: list[str]
                           ) -> tuple[dict | None, str, str | None]:
    """No automatic response on an alert that tries to instruct the agents.

    Returns (answer with create_ticket as action, risk raised to at least high, note).
    Without findings, everything is returned unchanged and the note is None.
    """
    if not findings:
        return answer, risk, None
    if answer is not None and answer.get("recommended_action") != "create_ticket":
        answer = {**answer, "recommended_action": "create_ticket"}
    if RANK.get(risk, 0) < RANK["high"]:
        risk = "high"
    note = (f"Possible prompt injection in the alert ({', '.join(findings)}): "
            "automatic response disabled, analyst review required")
    return answer, risk, note


def make_investigate(slm: LLM | None, rag=None):
    def investigate(state: IncidentState) -> dict:
        if slm is None:  # CI / tests: no model, the rule-based verdict is kept
            return {}
        answer, verdict, note = investigate_alert(state, slm)
        context = {**state.context, "slm": answer, "slm_model": slm.name}
        update = {"verdict": verdict, "hypotheses": [*state.hypotheses, note], "context": context}
        if verdict == "needs_review" and state.risk in ("unknown", "low"):
            update["risk"] = "medium"  # an uncertain alert must never look benign (Botaina)
        elif verdict == "true_positive" and state.risk in ("unknown", "low"):
            # A true positive is never below medium (team rule, actions.risk_from_verdict). The
            # triage risk is only a first guess: the 3B model rated an LSASS dump "low" (CS-0084).
            update["risk"] = "medium"

        findings = scan_alert(state.alert)
        answer, risk, injection_note = apply_injection_policy(
            answer, update.get("risk", state.risk), findings)
        if injection_note:
            update["risk"] = risk
            update["hypotheses"].append(injection_note)
            context.update({"slm": answer, "injection_findings": findings})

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
        counts, sources = rag_techniques(state.evidence)
        rag_top = counts.most_common(1)[0] if counts else None
        if rag_top and technique != "NONE" and not in_rag:
            update["hypotheses"].append(
                f"RAG sources point to {rag_top[0]} ({rag_top[1]}/{sources} sources), "
                f"not to the SLM technique {technique}")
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
                        "rag_technique": rag_top[0] if rag_top else None,
                        "confidence": confidence(verified, in_rag)})
        update["evidence"] = evidence
        return update
    return investigate

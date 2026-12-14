"""LangGraph workflow for CyberSOC AI (W2 #8, W3 #12, W4, W5 #20).

START -> triage -> retrieve -> (low risk and no SLM? -> END) -> investigate -> response
      -> (uncertain SLM answer? -> escalate -> END)
      -> validate_action -> human_approval (pause until the analyst decides) -> END

triage uses the LLM agent (agents/triage_llm.py) when an LLM is given, otherwise
the keyword rules. retrieve uses the RAG agent (agents/rag.py, Soukaina's hybrid
retriever) when one is given, otherwise the offline stand-in. investigate asks Lina's
fine-tuned SLM (agents/investigate.py) when one is given, otherwise it is skipped.
response (W5) turns the SLM's suggested action name into a guarded Action or a
Recommendation (agents/actions.py build_action); without an SLM it keeps the W2 rules.
Conditional edges (issue #20): an uncertain SLM answer (needs_review, invalid answer or
confidence < ESCALATION_CONFIDENCE) goes to escalate (ticket for an L2 analyst, no action);
every executable action goes to human_approval (mandatory approval, stricter than
"high-risk only" because a hidden instruction in an alert can push the model to
recommend isolate_host).
run_investigation() stops at human_approval and returns the actions with status
"proposed"; resume_investigation() applies the analyst's decisions. The pause is saved in
SQLite (CYBERSOC_CHECKPOINT_DB), so it can be resumed after a restart.
"""

import os
import sqlite3
import sys
import uuid
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Literal

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from agents.actions import build_action, risk_score
from agents.investigate import SLM_MODEL, make_investigate
from agents.llm import LLM, OllamaLLM
from agents.rag import RagAgent
from agents.tracing import add_tracing
from agents.triage_llm import SUSPICIOUS, alert_text, triage_alert  # noqa: F401
from schemas.models import (
    Action,
    Alert,
    Evidence,
    IncidentState,
    Investigation,
    Recommendation,
    Source,
)

Retriever = Callable[[str], list[str]]
Decision = Literal["approved", "rejected"]
DECISIONS = ("approved", "rejected")

VERDICT = {"unknown": "needs_review", "low": "benign", "medium": "needs_review",
           "high": "true_positive", "critical": "true_positive"}

# Allowlist of our own classes the checkpoint may rebuild (blocks insecure deserialization).
_SERDE = JsonPlusSerializer(allowed_msgpack_modules=[
    ("schemas.models", name) for name in ("Alert", "Evidence", "Action", "Recommendation", "IncidentState")
])

# Where each incident's graph stopped is stored in SQLite (one thread per incident_id), so a
# pending approval survives a server restart and can be resumed days later (issue #20).
CHECKPOINT_DB_ENV = "CYBERSOC_CHECKPOINT_DB"
DEFAULT_CHECKPOINT_DB = "checkpoints/incidents.sqlite"  # git-ignored


def make_checkpointer(path: str) -> SqliteSaver:
    """Durable checkpointer on a SQLite file (":memory:" for a throwaway one)."""
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: LangGraph may use the connection from worker threads;
    # SqliteSaver serializes access with its own lock.
    return SqliteSaver(sqlite3.connect(path, check_same_thread=False), serde=_SERDE)


@lru_cache(maxsize=1)
def get_checkpointer() -> SqliteSaver:
    """One shared checkpointer per process; the path comes from CYBERSOC_CHECKPOINT_DB.

    Tests change the variable and call get_checkpointer.cache_clear() to simulate a restart.
    """
    return make_checkpointer(os.environ.get(CHECKPOINT_DB_ENV, DEFAULT_CHECKPOINT_DB))


def offline_retriever(query: str) -> list[str]:
    """Stand-in for tests/CI (no index, no Neo4j). The real app passes rag=RagAgent()."""
    return [f"offline context for: {query[:60]}"]


def make_triage(llm: LLM | None):
    def triage(state: IncidentState) -> dict:
        result, source = triage_alert(state.alert, llm)
        context = {**state.context, "triage_hits": result.hits, "external_dst": result.external_dst,
                   "triage": result.model_dump(mode="json"), "triage_source": source}
        return {"risk": result.risk_level, "context": context,
                "hypotheses": [*state.hypotheses, *result.reasons]}
    return triage


def make_retrieve(retriever: Retriever, rag: RagAgent | None = None):
    def retrieve(state: IncidentState) -> dict:
        if rag is None:
            found = retriever(alert_text(state.alert))
            wrapped = [Evidence(source="retriever", text=t) for t in found]
            return {"evidence": [*state.evidence, *wrapped]}
        evidence, info = rag(state.alert)
        return {"evidence": [*state.evidence, *evidence],
                "context": {**state.context, "retrieval": info}}
    return retrieve


def route_after_retrieve(state: IncidentState) -> str:
    """Rules-only mode (no SLM): low-risk alerts stop here; the others are investigated."""
    return "end" if state.risk == "low" else "investigate"


def make_route_after_retrieve(slm: LLM | None):
    """With an SLM, every alert is investigated: a "low" triage only sets the priority.

    W6 benchmark (issue #22): the 3B triage model rated two real attacks "low" (CS-0084, an
    LSASS dump via comsvcs.dll, and CS-0175), which closed them before the fine-tuned SLM could
    check them. A cheap triage model must not be able to close an alert on its own.
    """
    if slm is None:
        return route_after_retrieve

    def always_investigate(state: IncidentState) -> str:
        return "investigate"

    return always_investigate


ESCALATION_CONFIDENCE = 0.5  # below this the SLM answer is not trusted enough to act (W5)
ROLLBACK = {
    "isolate_host": "Release the isolation of {target} (reconnect it to the network)",
    "block_ip": "Remove the firewall block on {target}",
    "disable_account": "Re-enable the account {target}",
}


def _rule_actions(state: IncidentState) -> list[Action]:
    """W2 rules, kept when no SLM is used (CI / tests)."""
    alert, actions = state.alert, []
    if state.context.get("external_dst"):
        actions.append(Action(
            action_id=f"ACT-{alert.alert_id}-{len(actions) + 1}", type="block_ip",
            target=str(alert.dst_ip), params={"duration_min": 60},
            justification=f"Outbound connection to external IP {alert.dst_ip} ({alert.rule_title})",
            risk_level=state.risk,
        ))
    if state.risk in ("high", "critical"):
        hits = ", ".join(state.context.get("triage_hits", [])) or "see triage reasons"
        actions.append(Action(
            action_id=f"ACT-{alert.alert_id}-{len(actions) + 1}", type="isolate_host",
            target=alert.host, justification=f"High-risk activity on {alert.host}: {hits}",
            risk_level=state.risk,
        ))
    return actions


def _finalize(action: Action, evidence_ids: list[str]) -> Action:
    """Attach the supporting sources and the rollback plan (issue #20)."""
    rollback = ROLLBACK[action.type].format(target=action.target)
    return action.model_copy(update={"evidence_ids": evidence_ids, "rollback": rollback})


def escalation_reason(state: IncidentState) -> str | None:
    """Why the SLM answer must not lead to an action (None = it can be used)."""
    if state.context.get("slm") is None:
        return "SLM answer missing or invalid"
    if state.verdict != "true_positive":
        return f"verdict {state.verdict}"
    conf = state.context.get("confidence")
    if conf is None or conf < ESCALATION_CONFIDENCE:
        return f"low confidence ({conf})"
    return None


def make_response(known_hosts: set[str] | None = None):
    def response(state: IncidentState) -> dict:
        evidence_ids = list(dict.fromkeys(s.id for s in _sources(state.evidence)))
        if "slm_model" not in state.context:  # no SLM in this run: W2 rules
            return {"proposed_actions": [_finalize(a, evidence_ids) for a in _rule_actions(state)]}
        reason = escalation_reason(state)
        if reason:
            return {"proposed_actions": [],
                    "context": {**state.context, "escalation_reason": reason}}
        name = state.context["slm"].get("recommended_action")
        result = build_action(
            name, state.alert, risk_level=state.risk, verdict=state.verdict, known_hosts=known_hosts,
            justification=f"SLM suggested {name} for {state.alert.rule_title} on {state.alert.host}",
        )
        if isinstance(result, Action):
            return {"proposed_actions": [_finalize(result, evidence_ids)]}
        return {"proposed_actions": [], "recommendations": [*state.recommendations, result]}
    return response


def route_after_response(state: IncidentState) -> str:
    """Conditional edge (issue #20): an uncertain SLM answer goes to a human, never to an action."""
    return "escalate" if state.context.get("escalation_reason") else "validate_action"


def escalate(state: IncidentState) -> dict:
    """Low confidence / needs_review: no action, a ticket for an L2 analyst instead."""
    reason = state.context["escalation_reason"]
    ticket = Recommendation(
        type="create_ticket",
        justification=f"Escalated to an L2 analyst: {reason}",
        params={"alert_id": state.alert.alert_id, "severity": state.risk,
                "escalate_to": "L2", "reason": reason},
    )
    return {"proposed_actions": [], "recommendations": [*state.recommendations, ticket],
            "hypotheses": [*state.hypotheses, f"Escalated to L2: {reason}"]}


def validate_action(state: IncidentState) -> dict:
    """Pre-check before the web app's own validate_action: drop duplicate actions."""
    seen, kept = set(), []
    for action in state.proposed_actions:
        key = (action.type, action.target)
        if key not in seen:
            seen.add(key)
            kept.append(action)
    return {"proposed_actions": kept}


def human_approval(state: IncidentState) -> dict:
    """Human-in-the-loop: pause until the SOC analyst approves/rejects each action.

    interrupt() stops the graph here; resume_investigation() restarts it with
    {action_id: "approved" | "rejected"}. A missing decision counts as rejected (safe default).
    """
    if not state.proposed_actions:
        return {}
    decisions = interrupt({
        "question": "Approve or reject each proposed action",
        "actions": [a.model_dump(mode="json") for a in state.proposed_actions],
    })
    updated, approved = [], []
    for action in state.proposed_actions:
        decision = decisions.get(action.action_id, "rejected")
        updated.append(action.model_copy(update={"status": decision}))
        if decision == "approved":
            approved.append(action.action_id)
    return {"proposed_actions": updated, "approvals": [*state.approvals, *approved]}


def build_graph(retriever: Retriever = offline_retriever, checkpointer=None, llm: LLM | None = None,
                rag: RagAgent | None = None, slm: LLM | None = None,
                known_hosts: set[str] | None = None):
    """Without a checkpointer (unit tests) there is no pause: validate_action -> END.

    The investigate node is always added (slm=None makes it a no-op), so the graph has the
    same nodes when resume_investigation() rebuilds it without a model.
    known_hosts: inventory used by build_action (None = inventory check skipped).
    """
    graph = StateGraph(IncidentState)
    graph.add_node("triage", make_triage(llm))
    graph.add_node("retrieve", make_retrieve(retriever, rag))
    graph.add_node("investigate", make_investigate(slm, rag))
    graph.add_node("response", make_response(known_hosts))
    graph.add_node("escalate", escalate)
    graph.add_node("validate_action", validate_action)
    graph.add_edge(START, "triage")
    graph.add_edge("triage", "retrieve")
    graph.add_conditional_edges("retrieve", make_route_after_retrieve(slm),
                                {"investigate": "investigate", "end": END})
    graph.add_edge("investigate", "response")
    graph.add_conditional_edges("response", route_after_response,
                                {"escalate": "escalate", "validate_action": "validate_action"})
    graph.add_edge("escalate", END)
    if checkpointer is None:
        graph.add_edge("validate_action", END)
        return graph.compile()
    graph.add_node("human_approval", human_approval)
    graph.add_edge("validate_action", "human_approval")
    graph.add_edge("human_approval", END)
    return graph.compile(checkpointer=checkpointer)


def _config(incident_id: str) -> dict:
    return {"configurable": {"thread_id": incident_id}}


def _run_config(incident_id: str) -> dict:
    """Config for graph.invoke(): same thread + Langfuse tracing (W3 #12)."""
    return add_tracing(_config(incident_id), incident_id)


EXPLANATION_LEAD = {"true_positive": "Likely true positive", "false_positive": "Likely false positive",
                    "benign": "Likely benign", "needs_review": "Manual review required"}
EXPLANATION_CHARS = 1500


def _sources(evidence: list[Evidence]) -> list[Source]:
    """Botaina's sources: retrieved items only (the SLM's own answer is not a source).

    score = retrieval relevance clipped to [0, 1]; a technique_profile is an exact ID lookup
    in the knowledge graph, so it gets 1.0. trust stays "untrusted" until the retriever
    reports a verified provenance (contract 2); Botaina's rule: missing info -> untrusted.
    """
    out = []
    for item in evidence:
        if item.source == "slm":
            continue
        score = 1.0 if item.source == "technique_profile" else min(max(item.score or 0.0, 0.0), 1.0)
        out.append(Source(id=item.ref_id or item.source, type=item.source, score=score,
                          trust="untrusted"))
    return out


def _explanation(verdict: str, hypotheses: list[str]) -> str:
    text = " ".join(h.rstrip(". ") + "." for h in hypotheses)
    return f"{EXPLANATION_LEAD[verdict]}. {text}".strip()[:EXPLANATION_CHARS]


def _to_investigation(graph, incident_id: str) -> Investigation:
    snapshot = graph.get_state(_config(incident_id))
    state = IncidentState.model_validate(snapshot.values)
    waiting = bool(snapshot.next)
    verdict = state.verdict or VERDICT[state.risk]  # SLM verdict when investigated (W4)
    summary = (f"{state.alert.rule_title} on {state.alert.host}: risk {state.risk}, "
               f"{len(state.proposed_actions)} action(s) proposed")
    return Investigation(
        incident_id=incident_id,
        alert_id=state.alert.alert_id,
        status="awaiting_approval" if waiting else "closed",
        verdict=verdict,
        summary=summary + (" (awaiting approval)" if waiting else ""),
        risk_level=state.risk,
        hypotheses=state.hypotheses,
        evidence=state.evidence,
        proposed_actions=state.proposed_actions,
        recommendations=state.recommendations,
        risk_score=risk_score(state.risk, state.context.get("confidence")),
        explanation=_explanation(verdict, state.hypotheses),
        sources=_sources(state.evidence),
    )


def run_investigation(alert: dict | Alert, retriever: Retriever = offline_retriever,
                      llm: LLM | None = None, rag: RagAgent | None = None,
                      slm: LLM | None = None, known_hosts: set[str] | None = None) -> Investigation:
    """Entry point called by the web app (Botaina's backend).

    llm=None uses the keyword rules (CI, no model). Pass OllamaLLM() to use the SLM.
    rag=None uses the offline stand-in. Pass RagAgent() to use Soukaina's hybrid retriever.
    slm=None skips the investigation. Pass OllamaLLM(SLM_MODEL) to use Lina's fine-tuned model.
    known_hosts: the inventory (e.g. the backend's KNOWN_HOSTS), so an unknown host is never isolated.
    If actions are proposed, returns status "awaiting_approval" and the actions stay "proposed".
    """
    alert = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
    incident_id = f"INC-{uuid.uuid4().hex[:8]}"
    graph = build_graph(retriever, checkpointer=get_checkpointer(), llm=llm, rag=rag, slm=slm,
                        known_hosts=known_hosts)
    graph.invoke(IncidentState(alert=alert), _run_config(incident_id))
    return _to_investigation(graph, incident_id)


def resume_investigation(incident_id: str, decisions: dict[str, Decision]) -> Investigation:
    """Called by the web app when the analyst clicks Approve / Reject.

    decisions = {action_id: "approved" | "rejected"}; actions left out are rejected.
    """
    graph = build_graph(checkpointer=get_checkpointer())
    snapshot = graph.get_state(_config(incident_id))
    if not snapshot.next:
        raise ValueError(f"{incident_id} is not waiting for approval")
    pending = {a.action_id for a in IncidentState.model_validate(snapshot.values).proposed_actions}
    unknown = set(decisions) - pending
    bad = {v for v in decisions.values() if v not in DECISIONS}
    if unknown or bad:
        raise ValueError(f"invalid decisions: unknown ids {sorted(unknown)}, bad values {sorted(bad)}")
    graph.invoke(Command(resume=decisions), _run_config(incident_id))
    return _to_investigation(graph, incident_id)


if __name__ == "__main__":
    demo = {
        "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
        "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
        "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
        "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
    }
    llm = OllamaLLM() if "--llm" in sys.argv else None
    rag = RagAgent() if "--rag" in sys.argv else None
    slm = OllamaLLM(SLM_MODEL) if "--slm" in sys.argv else None
    print(f"Triage with: {llm.name if llm else 'keyword rules'} | "
          f"Retrieval with: {rag.mode + ' RAG' if rag else 'offline stand-in'} | "
          f"Investigation with: {slm.name if slm else 'skipped'}")
    demo_hosts = {"WS-014", "SRV-02", "SRV-09", "DC-01"}  # as in app/backend/inventory.py
    paused = run_investigation(demo, llm=llm, rag=rag, slm=slm, known_hosts=demo_hosts)
    print(f"=== 1. Investigation ({paused.status}) ===")
    print(paused.model_dump_json(indent=2))
    if paused.status == "awaiting_approval":
        # the analyst approves the first action; any action left out is rejected (safe default)
        first = paused.proposed_actions[0].action_id
        done = resume_investigation(paused.incident_id, {first: "approved"})
        print("=== 2. After the analyst's decision ===")
        print(done.model_dump_json(indent=2))

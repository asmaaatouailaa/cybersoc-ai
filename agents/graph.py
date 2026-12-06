"""LangGraph skeleton for CyberSOC AI (W2, issue #8).

START -> triage -> retrieve -> (low risk? -> END) -> response -> validate_action -> END
Nodes are rule-based placeholders; W3 replaces triage/response with LLM agents.
"""

import uuid
from typing import Callable

from langgraph.graph import END, START, StateGraph

from schemas.models import Action, Alert, Evidence, IncidentState, Investigation

Retriever = Callable[[str], list[str]]

SUSPICIOUS = ("powershell", "-enc", "mimikatz", "lsass", "psexec", "procdump")
VERDICT = {"unknown": "needs_review", "low": "benign", "medium": "needs_review",
           "high": "true_positive", "critical": "true_positive"}


def offline_retriever(query: str) -> list[str]:
    """Stand-in for tests/CI (no Neo4j). The real app injects Soukaina's hybrid retriever."""
    return [f"offline context for: {query[:60]}"]


def _alert_text(alert: Alert) -> str:
    return " ".join(filter(None, [alert.rule_title, alert.process, alert.command_line]))


def triage(state: IncidentState) -> dict:
    """Placeholder: risk from suspicious keywords + external destination IP."""
    alert = state.alert
    hits = [k for k in SUSPICIOUS if k in _alert_text(alert).lower()]
    external = alert.dst_ip is not None and alert.dst_ip.is_global
    if hits and external:
        risk = "high"
    elif hits or external:
        risk = "medium"
    else:
        risk = "low"
    context = {**state.context, "triage_hits": hits, "external_dst": external}
    return {"risk": risk, "context": context}


def make_retrieve(retriever: Retriever):
    def retrieve(state: IncidentState) -> dict:
        found = retriever(_alert_text(state.alert))
        wrapped = [Evidence(source="retriever", text=t) for t in found]
        return {"evidence": [*state.evidence, *wrapped]}
    return retrieve


def route_after_retrieve(state: IncidentState) -> str:
    return "end" if state.risk == "low" else "response"


def response(state: IncidentState) -> dict:
    """Placeholder: propose contract-4 actions from the triage result."""
    alert, actions = state.alert, []
    if state.context.get("external_dst"):
        actions.append(Action(
            action_id=f"ACT-{alert.alert_id}-{len(actions) + 1}", type="block_ip",
            target=str(alert.dst_ip), params={"duration_min": 60},
            justification=f"Outbound connection to external IP {alert.dst_ip} ({alert.rule_title})",
            risk_level=state.risk,
        ))
    if state.risk in ("high", "critical"):
        hits = ", ".join(state.context.get("triage_hits", []))
        actions.append(Action(
            action_id=f"ACT-{alert.alert_id}-{len(actions) + 1}", type="isolate_host",
            target=alert.host, justification=f"High-risk activity on {alert.host}: {hits}",
            risk_level=state.risk,
        ))
    return {"proposed_actions": actions}


def validate_action(state: IncidentState) -> dict:
    """Pre-check before the web app's own validate_action: drop duplicate actions.
    The human-approval interrupt is added in the next step."""
    seen, kept = set(), []
    for action in state.proposed_actions:
        key = (action.type, action.target)
        if key not in seen:
            seen.add(key)
            kept.append(action)
    return {"proposed_actions": kept}


def build_graph(retriever: Retriever = offline_retriever):
    graph = StateGraph(IncidentState)
    graph.add_node("triage", triage)
    graph.add_node("retrieve", make_retrieve(retriever))
    graph.add_node("response", response)
    graph.add_node("validate_action", validate_action)
    graph.add_edge(START, "triage")
    graph.add_edge("triage", "retrieve")
    graph.add_conditional_edges("retrieve", route_after_retrieve,
                                {"response": "response", "end": END})
    graph.add_edge("response", "validate_action")
    graph.add_edge("validate_action", END)
    return graph.compile()


def run_investigation(alert: dict | Alert, retriever: Retriever = offline_retriever) -> Investigation:
    """Entry point called by the web app (Botaina's backend)."""
    alert = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
    final = build_graph(retriever).invoke(IncidentState(alert=alert))
    state = IncidentState.model_validate(final)
    return Investigation(
        incident_id=f"INC-{uuid.uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        verdict=VERDICT[state.risk],
        summary=f"{alert.rule_title} on {alert.host}: risk {state.risk}, "
                f"{len(state.proposed_actions)} action(s) proposed",
        risk_level=state.risk,
        hypotheses=state.hypotheses,
        evidence=state.evidence,
        proposed_actions=state.proposed_actions,
    )


if __name__ == "__main__":
    demo = {
        "alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
        "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
        "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
        "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
    }
    print(run_investigation(demo).model_dump_json(indent=2))
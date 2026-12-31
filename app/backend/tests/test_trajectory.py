import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient

import audit, tempfile, pathlib
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_trajectory_test.jsonl"

import agent_bridge
import main
import mock_data
from auth import create_token, USERS

client = TestClient(main.app)


def headers(user):
    return {"Authorization": f"Bearer {create_token(user, USERS[user]['role'])}"}


# ---- lecture de la trajectoire sur un petit graphe de même forme que celui de l'agent
def _toy_graph():
    pytest.importorskip("langgraph")
    from pydantic import BaseModel, Field
    from langgraph.graph import StateGraph, START, END
    from langgraph.types import interrupt
    try:
        from langgraph.checkpoint.memory import InMemorySaver as Saver
    except ImportError:
        from langgraph.checkpoint.memory import MemorySaver as Saver

    class Ev(BaseModel):
        source: str
        text: str

    class State(BaseModel):
        alert_id: str
        context: dict[str, Any] = Field(default_factory=dict)
        hypotheses: list[str] = Field(default_factory=list)
        evidence: list[Ev] = Field(default_factory=list)
        risk: str = "unknown"
        verdict: str | None = None
        proposed_actions: list[dict] = Field(default_factory=list)
        approvals: list[str] = Field(default_factory=list)

    def triage(s): return {"risk": "medium", "context": {"triage_source": "rules"}, "hypotheses": ["kw powershell"]}
    def retrieve(s): return {"evidence": [Ev(source="technique_profile", text="x" * 500)]}
    def investigate(s): return {"verdict": "true_positive", "context": {**s.context, "confidence": 0.7}}
    def response(s): return {"proposed_actions": [{"action_id": "ACT-1", "type": "isolate_host"}]}
    def human_approval(s):
        decisions = interrupt({"pending": ["ACT-1"]})
        return {"approvals": [k for k, v in decisions.items() if v == "approved"]}

    g = StateGraph(State)
    for name, fn in [("triage", triage), ("retrieve", retrieve), ("investigate", investigate),
                     ("response", response), ("human_approval", human_approval)]:
        g.add_node(name, fn)
    g.add_edge(START, "triage"); g.add_edge("triage", "retrieve"); g.add_edge("retrieve", "investigate")
    g.add_edge("investigate", "response"); g.add_edge("response", "human_approval"); g.add_edge("human_approval", END)
    return g.compile(checkpointer=Saver()), State


def test_trajectory_lists_each_node_and_the_pause():
    graph, State = _toy_graph()
    cfg = {"configurable": {"thread_id": "INC-1"}}
    graph.invoke(State(alert_id="A-001"), cfg)
    t = agent_bridge.trajectory_from_graph(graph, cfg)
    assert [s["node"] for s in t["steps"]] == ["triage", "retrieve", "investigate", "response"]
    assert t["waiting_for"] == ["human_approval"]                       # l'agent attend l'humain
    triage = t["steps"][0]["changes"]
    assert triage["risk"] == "medium" and triage["hypotheses"]["count"] == 1
    ev = t["steps"][1]["changes"]["evidence"]
    assert ev["count"] == 1 and len(ev["last"]) <= 200                  # texte borné
    assert t["steps"][2]["changes"]["verdict"] == "true_positive"
    assert "alert" not in triage and "alert_id" not in triage


def test_trajectory_after_resume_shows_human_approval():
    graph, State = _toy_graph()
    from langgraph.types import Command
    cfg = {"configurable": {"thread_id": "INC-2"}}
    graph.invoke(State(alert_id="A-001"), cfg)
    graph.invoke(Command(resume={"ACT-1": "approved"}), cfg)
    t = agent_bridge.trajectory_from_graph(graph, cfg)
    assert [s["node"] for s in t["steps"]][-1] == "human_approval"
    assert t["steps"][-1]["changes"]["approvals"]["count"] == 1
    assert t["waiting_for"] == []


# ---- route
@pytest.fixture(autouse=True)
def investigations():
    saved = copy.deepcopy(mock_data.INVESTIGATIONS)
    yield
    mock_data.INVESTIGATIONS.clear(); mock_data.INVESTIGATIONS.update(saved)


def test_trajectory_route_requires_authentication():
    assert client.get("/investigations/A-001/trajectory").status_code == 401


def test_trajectory_route_404_without_agent_run():
    mock_data.INVESTIGATIONS["A-001"] = {"alert_id": "A-001"}          # données simulées : pas d'incident
    assert client.get("/investigations/A-001/trajectory", headers=headers("analyste1")).status_code == 404


def test_trajectory_route_returns_steps(monkeypatch):
    mock_data.INVESTIGATIONS["A-001"] = {"alert_id": "A-001", "incident_id": "INC-9"}
    monkeypatch.setattr(main, "agent_trajectory",
                        lambda iid: {"steps": [{"node": "triage", "changes": {"risk": "high"}}], "waiting_for": []})
    r = client.get("/investigations/A-001/trajectory", headers=headers("analyste1"))
    assert r.status_code == 200 and r.json()["incident_id"] == "INC-9"
    assert r.json()["steps"][0]["node"] == "triage"


def test_trajectory_route_errors(monkeypatch):
    mock_data.INVESTIGATIONS["A-001"] = {"alert_id": "A-001", "incident_id": "INC-9"}

    def unavailable(iid): raise main.AgentUnavailable("langgraph manquant")
    monkeypatch.setattr(main, "agent_trajectory", unavailable)
    assert client.get("/investigations/A-001/trajectory", headers=headers("analyste1")).status_code == 503

    def boom(iid): raise RuntimeError("sqlite verrouillée")
    monkeypatch.setattr(main, "agent_trajectory", boom)
    assert client.get("/investigations/A-001/trajectory", headers=headers("analyste1")).status_code == 502
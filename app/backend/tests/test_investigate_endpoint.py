import copy

import pytest
from fastapi.testclient import TestClient

import audit, tempfile, pathlib
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_investigate_test.jsonl"

import main
import mock_data
from auth import create_token, USERS
import io
import json as _json
import urllib.error


client = TestClient(main.app)


def headers(user):
    return {"Authorization": f"Bearer {create_token(user, USERS[user]['role'])}"}


class FakeInvestigation:
    """Imite l'objet Investigation de l'agent (modèle Pydantic de schemas/models.py)."""
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def model_dump(self, mode="json"):
        return dict(self.__dict__)


def fake_investigation(actions, verdict="true_positive", incident_id="INC-0000abcd"):
    return FakeInvestigation(
        incident_id=incident_id, alert_id="A-001", status="awaiting_approval", verdict=verdict,
        risk_level="high", risk_score=87, explanation="PowerShell encodé vers une IP externe.",
        sources=[{"id": "T1059.001", "type": "mitre_attack", "score": 0.9, "trust": "trusted"}],
        proposed_actions=actions, recommendations=[{"type": "create_ticket", "target": "A-001"}])


GOOD_ACTION = {"action_id": "ACT-A1", "type": "isolate_host", "target": "WS-014", "params": {"host": "WS-014"},
               "justification": "agent", "risk_level": "high", "status": "proposed",
               "evidence_ids": ["T1059.001"], "rollback": "restore network"}
BAD_ACTION = {"action_id": "ACT-A2", "type": "isolate_host", "target": "DC-01", "params": {},
              "justification": "agent", "risk_level": "high", "status": "proposed"}
ALIAS_ACTION = {"action_id": "ACT-A3", "type": "disable_user", "target": "jdoe", "params": {"user": "jdoe"},
                "justification": "agent", "risk_level": "high", "status": "proposed"}


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    saved_actions = copy.deepcopy(mock_data.ACTIONS)
    saved_inv = copy.deepcopy(mock_data.INVESTIGATIONS)
    main.APPROVALS.clear(); main.INCIDENTS.clear()
    calls = {"start": [], "resume": []}
    monkeypatch.setattr(main, "resume_investigation",
                        lambda iid, decisions: calls["resume"].append((iid, decisions)) or FakeInvestigation(status="closed"))
    yield calls
    mock_data.ACTIONS[:] = saved_actions
    mock_data.INVESTIGATIONS.clear(); mock_data.INVESTIGATIONS.update(saved_inv)
    main.APPROVALS.clear(); main.INCIDENTS.clear()


def use_agent(monkeypatch, calls, result):
    def fake_start(alert):
        calls["start"].append(alert)
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(main, "start_investigation", fake_start)


def test_requires_authentication():
    assert client.post("/alerts/A-001/investigate").status_code == 401


def test_unknown_alert():
    assert client.post("/alerts/A-999/investigate", headers=headers("analyste1")).status_code == 404


def test_analyst_can_investigate_and_actions_are_validated(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION, BAD_ACTION, ALIAS_ACTION]))
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert r.status_code == 200
    status = {a["action_id"]: a["status"] for a in r.json()["actions"]}
    assert status == {"INC-0000abcd.ACT-A1": "validated", "INC-0000abcd.ACT-A2": "rejected",
                      "INC-0000abcd.ACT-A3": "validated"}      # DC-01 refusée ; alias normalisé
    assert [a["type"] for a in r.json()["actions"] if a["action_id"] == "INC-0000abcd.ACT-A3"] == ["disable_account"]
    assert r.json()["investigation"]["incident_id"] == "INC-0000abcd"
    assert isolate["resume"] == []                      # des actions attendent encore l'humain
    # l'agent ne reçoit que les champs du contrat 1
    assert set(isolate["start"][0]) <= set(main.ALERTS[0]) and "label" not in isolate["start"][0]


def test_agent_never_executes_anything(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION]))
    client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert all(a["status"] != "executed" for a in mock_data.ACTIONS)
    # un analyste ne peut pas approuver l'action proposée par l'agent
    assert client.post("/actions/INC-0000abcd.ACT-A1/approve", headers=headers("analyste1")).status_code == 403


def test_resume_called_once_when_all_actions_decided(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION, ALIAS_ACTION]))
    client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    h = headers("approbateur1")
    assert client.post("/actions/INC-0000abcd.ACT-A1/approve", headers=h).status_code == 200
    assert isolate["resume"] == []                      # ACT-A3 est encore en attente
    assert client.post("/actions/INC-0000abcd.ACT-A3/reject", headers=h).status_code == 200
    assert len(isolate["resume"]) == 1                  # une seule reprise
    iid, decisions = isolate["resume"][0]
    assert iid == "INC-0000abcd" and decisions == {"ACT-A1": "approved", "ACT-A3": "rejected"}
    # l'exécution ne relance pas l'agent
    assert client.post("/actions/INC-0000abcd.ACT-A1/execute", headers=h).status_code == 200
    assert len(isolate["resume"]) == 1


def test_all_actions_refused_by_validation_resumes_immediately(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([BAD_ACTION]))
    client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert isolate["resume"] == [("INC-0000abcd", {"ACT-A2": "rejected"})]


def test_resume_failure_does_not_break_approval(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION]))
    client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    def boom(iid, decisions): raise ValueError("incident déjà repris")
    monkeypatch.setattr(main, "resume_investigation", boom)
    r = client.post("/actions/INC-0000abcd.ACT-A1/approve", headers=headers("approbateur1"))
    assert r.status_code == 200 and r.json()["status"] == "approved"


@pytest.mark.parametrize("bad", [
    {"verdict": "closed"},                       # valeur hors enum
    {"risk_score": 150},                         # hors bornes
    {"sources": [{"id": "x", "type": "t", "score": 0.5, "trust": "high"}]},   # trust invalide
])
def test_invalid_agent_output_is_rejected(monkeypatch, isolate, bad):
    inv = fake_investigation([GOOD_ACTION])
    inv.__dict__.update(bad)
    use_agent(monkeypatch, isolate, inv)
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert r.status_code == 502
    assert not any(a.get("incident_id") for a in mock_data.ACTIONS)      # rien n'est stocké


def test_agent_failure_and_unavailable(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, RuntimeError("Ollama injoignable"))
    assert client.post("/alerts/A-001/investigate", headers=headers("analyste1")).status_code == 502
    use_agent(monkeypatch, isolate, main.AgentUnavailable("langgraph manquant"))
    assert client.post("/alerts/A-001/investigate", headers=headers("analyste1")).status_code == 503


def test_needs_review_is_kept(monkeypatch, isolate):
    inv = fake_investigation([], verdict="needs_review")
    inv.status = "closed"                                  # aucune action : l'agent n'attend personne
    use_agent(monkeypatch, isolate, inv)
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert r.status_code == 200 and r.json()["investigation"]["verdict"] == "needs_review"
    assert isolate["resume"] == []                         # jamais de reprise d'un incident déjà clos


def test_agent_action_ids_do_not_collide_with_existing_actions(monkeypatch, isolate):
    clash = {**GOOD_ACTION, "action_id": "ACT-1", "target": "SRV-02"}      # ACT-1 existe déjà dans le mock
    use_agent(monkeypatch, isolate, fake_investigation([clash]))
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert r.status_code == 200
    assert [a["action_id"] for a in r.json()["actions"]] == ["INC-0000abcd.ACT-1"]
    assert [a["target"] for a in mock_data.ACTIONS if a["action_id"] == "ACT-1"] == ["WS-014"]   # inchangée


def test_same_alert_investigated_twice_keeps_both_incidents(monkeypatch, isolate):
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION], incident_id="INC-11111111"))
    client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION], incident_id="INC-22222222"))
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert [a["action_id"] for a in r.json()["actions"]] == ["INC-22222222.ACT-A1"]
    h = headers("approbateur1")
    client.post("/actions/INC-22222222.ACT-A1/approve", headers=h)
    assert isolate["resume"] == [("INC-22222222", {"ACT-A1": "approved"})]     # identifiants d'origine


def test_duplicate_id_inside_one_incident_is_dropped(monkeypatch, isolate):
    twin = {**GOOD_ACTION, "target": "SRV-02"}                              # même action_id, autre cible
    use_agent(monkeypatch, isolate, fake_investigation([GOOD_ACTION, twin]))
    r = client.post("/alerts/A-001/investigate", headers=headers("analyste1"))
    assert [a["target"] for a in r.json()["actions"]] == ["WS-014"]         # la seconde est ignorée


def test_bridge_filters_alert_and_passes_inventory(monkeypatch):
    import agent_bridge
    monkeypatch.delenv("AGENT_MODE", raising=False)      # le test ne doit pas dépendre de ta session
    seen = {}

    class FakeGraph:
        SLM_MODEL = "modele-test"

        @staticmethod
        def run_investigation(alert, **kw):
            seen["alert"], seen["kw"] = alert, kw
            return "ok"

    monkeypatch.setattr(agent_bridge, "_graph", lambda: FakeGraph)
    assert agent_bridge.start_investigation({**main.ALERTS[0], "label": "true_positive"}) == "ok"
    assert "label" not in seen["alert"]                    # jamais d'étiquette vers l'agent
    assert {"WS-014", "DC-01"} <= seen["kw"]["known_hosts"]

def _fake_tags(monkeypatch, names=None, error=None):
    import agent_bridge

    def fake_urlopen(url, timeout=0):
        if error:
            raise error
        return io.BytesIO(_json.dumps({"models": [{"name": n} for n in (names or [])]}).encode())

    monkeypatch.setattr(agent_bridge.urllib.request, "urlopen", fake_urlopen)


def test_check_model_missing_is_refused(monkeypatch):
    import agent_bridge
    _fake_tags(monkeypatch, names=["qwen2.5:7b"])
    with pytest.raises(agent_bridge.AgentUnavailable, match="absent d'Ollama"):
        agent_bridge._check_model("cybersoc-slm-adv")


def test_check_model_present_is_accepted(monkeypatch):
    import agent_bridge
    _fake_tags(monkeypatch, names=["cybersoc-slm-adv:latest"])
    agent_bridge._check_model("cybersoc-slm-adv")            # ne lève pas
    _fake_tags(monkeypatch, names=["cybersoc-slm-nf4"])
    agent_bridge._check_model("cybersoc-slm-nf4")


def test_check_model_ollama_unreachable(monkeypatch):
    import agent_bridge
    _fake_tags(monkeypatch, error=urllib.error.URLError("connection refused"))
    with pytest.raises(agent_bridge.AgentUnavailable, match="injoignable"):
        agent_bridge._check_model("cybersoc-slm-adv")
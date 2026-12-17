import sys, os, copy, tempfile, pathlib
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import audit
audit.AUDIT_FILE = pathlib.Path(tempfile.gettempdir()) / "audit_test.jsonl"

import jwt
import pytest
from fastapi.testclient import TestClient
import auth, mock_data, main

client = TestClient(main.app)


def headers(user):
    r = client.post("/login", data={"username": user, "password": auth.DEMO_PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(autouse=True)
def reset_actions():
    saved = copy.deepcopy(mock_data.ACTIONS)
    main.APPROVALS.clear()
    yield
    mock_data.ACTIONS[:] = saved
    main.APPROVALS.clear()


def test_full_flow():
    h = headers("approbateur1")
    assert client.post("/actions/ACT-1/validate", headers=h).json()["action"]["status"] == "validated"
    assert client.post("/actions/ACT-1/execute", headers=h).status_code == 409   # pas encore approuvée
    assert client.post("/actions/ACT-1/approve", headers=h).json()["status"] == "approved"
    r = client.post("/actions/ACT-1/execute", headers=h)
    assert r.status_code == 200 and r.json()["action"]["status"] == "executed"


def test_cannot_approve_without_validation():
    assert client.post("/actions/ACT-1/approve", headers=headers("approbateur1")).status_code == 409


def test_protected_target_is_rejected():
    h = headers("approbateur1")
    r = client.post("/actions/ACT-3/validate", headers=h).json()
    assert r["action"]["status"] == "rejected" and r["validation"]["ok"] is False
    assert client.post("/actions/ACT-3/approve", headers=h).status_code == 409


def test_no_token():
    assert client.get("/alerts").status_code == 401


def test_analyst_cannot_approve():
    h = headers("analyste1")
    assert client.post("/actions/ACT-1/validate", headers=h).status_code == 200
    assert client.post("/actions/ACT-1/approve", headers=h).status_code == 403


def test_wrong_password():
    r = client.post("/login", data={"username": "approbateur1", "password": "faux"})
    assert r.status_code == 401


def test_expired_token():
    exp = datetime.now(timezone.utc) - timedelta(minutes=1)
    t = jwt.encode({"sub": "approbateur1", "exp": exp}, auth.SECRET, algorithm=auth.ALGO)
    assert client.get("/alerts", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_forged_token():
    exp = datetime.now(timezone.utc) + timedelta(minutes=5)
    t = jwt.encode({"sub": "admin1", "role": "administrateur", "exp": exp},
                   "autre-secret", algorithm=auth.ALGO)
    assert client.get("/alerts", headers={"Authorization": f"Bearer {t}"}).status_code == 401
def test_investigation_route():
    h = headers("analyste1")
    r = client.get("/investigations/A-001", headers=h)
    assert r.status_code == 200 and "risk_score" in r.json()
    assert client.get("/investigations/A-999", headers=h).status_code == 404    
def test_action_modified_after_approval_is_refused():
    h = headers("approbateur1")
    client.post("/actions/ACT-1/validate", headers=h)
    client.post("/actions/ACT-1/approve", headers=h)
    for a in mock_data.ACTIONS:
        if a["action_id"] == "ACT-1":
            a["target"] = "SRV-02"
    assert client.post("/actions/ACT-1/execute", headers=h).status_code == 409
    assert mock_data.ACTIONS[0]["status"] == "approved"      # pas exécutée

def test_forced_approved_status_without_approval_is_refused():
    h = headers("approbateur1")
    for a in mock_data.ACTIONS:
        if a["action_id"] == "ACT-1":
            a["status"] = "approved"                          # contournement : statut forcé
    assert client.post("/actions/ACT-1/execute", headers=h).status_code == 409
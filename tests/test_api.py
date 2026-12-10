"""Checks the HTTP contract with a fake retriever. Run: python tests/test_api.py
(needs: pip install fastapi httpx)"""
import sys
sys.path.insert(0, "src")
from fastapi.testclient import TestClient
from cybersoc.rag import api

class Fake:
    chunks = [1, 2, 3]
    def graph_status(self): return "snapshot"
    def technique_profile(self, tid, limit):
        if tid != "T1059.001": raise KeyError(tid)
        return {"id": tid, "name": "PowerShell", "tactics": ["execution"], "description": "d", "groups": [{"id": "G0016", "name": "APT29"}]}
    def retrieve(self, query, mode, k):
        res = {"context": f"[1] (technique T1003.001) {query}", "latency_ms": 1.5,
               "sources": [{"id": "T1003.001", "type": "technique", "score": 0.9}][:k]}
        if mode == "graph":
            res["warning"] = "graph unavailable (ConnectionError); used vector only"
        return res

api.app.dependency_overrides[api.get_retriever] = lambda: Fake()
c = TestClient(api.app)

r = c.post("/retrieve", json={"query": "lsass dump"}); j = r.json()
assert r.status_code == 200 and set(j) == {"context", "sources", "latency_ms"}, j      # default mode, no warning key
assert j["sources"][0]["id"] == "T1003.001"
j = c.post("/retrieve", json={"query": "x", "mode": "graph", "k": 3}).json()
assert "warning" in j
assert c.post("/retrieve", json={"query": "x", "mode": "bogus"}).status_code == 422
assert c.post("/retrieve", json={"query": ""}).status_code == 422
assert c.post("/retrieve", json={"query": "x", "k": 0}).status_code == 422
assert c.post("/retrieve", json={"query": "x", "k": 99}).status_code == 422
assert c.post("/retrieve", json={"query": "a" * 2001}).status_code == 422
assert c.get("/health").json() == {"status": "ok", "chunks": 3, "graph": "snapshot"}
j = c.get("/technique/T1059.001").json()
assert j["name"] == "PowerShell" and j["groups"][0]["id"] == "G0016", j
assert c.get("/technique/T9999").status_code == 404
assert c.get("/technique/bogus").status_code == 422
assert c.get("/technique/T1059.001?limit=99").status_code == 422
print("api tests passed")
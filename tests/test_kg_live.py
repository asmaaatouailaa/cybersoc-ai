"""Tests for the live knowledge graph shown in the web app (fake retriever: no Neo4j, no index).
Run:  python tests/test_kg_live.py
"""
import sys

sys.path.insert(0, "app/backend")
import kg_live
from kg_live import build_kg, technique_ids

ALERT = {"alert_id": "A-001", "rule_title": "Suspicious PowerShell EncodedCommand", "host": "WS-014",
         "user": "jdoe", "dst_ip": "185.220.101.5", "process": "powershell.exe"}
INV = {"sources": [{"id": "T1059.001", "type": "mitre_attack"}, {"id": "r-123", "type": "sigma"}],
       "explanation": "Consistent with T1059.001 and also T9999."}


class Fake:
    def graph_status(self):
        return "snapshot"

    def technique_profile(self, tid, limit):
        if tid == "T9999":
            raise KeyError(tid)
        assert tid == "T1059.001" and limit == 4
        return {"id": tid, "name": "PowerShell", "tactics": ["execution"],
                "related_techniques": [{"id": "T1059", "name": "Command and Scripting Interpreter"}],
                "rules": [{"id": f"rule-{i}", "name": f"Rule {i}"} for i in range(9)],
                "mitigations": [{"id": "M1042", "name": "Disable or Remove Feature or Program"}],
                "groups": [{"id": "G0016", "name": "APT29"}], "software": [{"id": "S0154", "name": "Cobalt Strike"}]}


class Broken:
    def graph_status(self):
        raise RuntimeError("boom")

    def technique_profile(self, tid, limit):
        raise RuntimeError("boom")


def test_technique_ids():
    assert technique_ids(INV) == ["T1059.001", "T9999"]               # order of appearance, no duplicates
    assert technique_ids({"evidence": [{"ref_id": "T1003"}, {"ref_id": "abc"}]}) == ["T1003"]
    assert technique_ids(None) == [] and technique_ids({}) == []
    many = {"explanation": "T1001 T1002 T1003 T1004 T1005"}
    assert len(technique_ids(many)) == kg_live.MAX_TECHNIQUES


def test_graph_shape():
    g = build_kg(ALERT, INV, retriever=Fake())
    assert g["source"] == "snapshot"
    ids = [n["id"] for n in g["nodes"]]
    assert len(ids) == len(set(ids)), "node ids must be unique"
    labels = {n["id"]: n["label"] for n in g["nodes"]}
    assert labels["A-001"] == "Alert" and labels["WS-014"] == "Host" and labels["jdoe"] == "User"
    assert labels["185.220.101.5"] == "IP" and labels["T1059.001"] == "Technique"
    assert labels["G0016"] == "Group" and labels["S0154"] == "Software" and labels["M1042"] == "Mitigation"
    assert sum(1 for n in g["nodes"] if n["label"] == "Rule") == kg_live.PER_KIND      # 9 offered, 4 shown
    for e in g["edges"]:                                                                # no dangling edge
        assert e["from"] in ids and e["to"] in ids, e
    rel = {(e["from"], e["to"]): e["rel"] for e in g["edges"]}
    assert rel[("A-001", "T1059.001")] == "USES_TECHNIQUE" and rel[("G0016", "T1059.001")] == "USES"
    assert rel[("M1042", "T1059.001")] == "MITIGATES" and rel[("rule-0", "T1059.001")] == "DETECTS"
    assert rel[("T1059.001", "T1059")] == "SUBTECHNIQUE_OF" and rel[("WS-014", "185.220.101.5")] == "CONNECTED_TO"


def test_fallbacks_return_none():
    assert build_kg(ALERT, INV, retriever=Broken()) is None            # never raises
    assert build_kg(ALERT, None, retriever=Fake()) is None             # no technique known for this alert
    assert build_kg(ALERT, {"explanation": "T9999 only"}, retriever=Fake()) is None   # unknown technique
    assert build_kg(None, INV, retriever=Fake()) is None


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
"""Graph shown in the web app, built from the real knowledge graph.

The retriever reads Neo4j when it is running and the offline snapshot otherwise (see
src/cybersoc/rag/retriever.py), so this works with or without Neo4j. Same shape as the mock graph in
mock_data.KG: {"nodes": [{"id","label","props"}], "edges": [{"from","to","rel"}]}, plus "source"
("neo4j" or "snapshot") so the demo can say where the facts come from.

build_kg() returns None when it cannot build a graph (no retriever, no technique known for the alert):
the caller then falls back to the mock graph. It never raises.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
MAX_TECHNIQUES = 3
PER_KIND = 4                      # related items shown per kind, so the picture stays readable
# profile key -> (node label, relation, direction: True = item -> technique)
RELATED = {"rules": ("Rule", "DETECTS", True), "mitigations": ("Mitigation", "MITIGATES", True),
           "groups": ("Group", "USES", True), "software": ("Software", "USES", True),
           "related_techniques": ("Technique", "SUBTECHNIQUE_OF", False)}

_retriever = None


def get_retriever():
    """One shared Retriever (loads the index once). Raises if the project code or index is missing."""
    global _retriever
    if _retriever is None:
        try:
            from cybersoc.rag.retriever import Retriever
        except ImportError:
            sys.path.insert(0, str(ROOT / "src"))
            from cybersoc.rag.retriever import Retriever
        _retriever = Retriever()
    return _retriever


def technique_ids(investigation):
    """Technique ids tied to this alert by the investigation: its sources and evidence first, then the
    explanation and hypotheses text. Order of appearance, no duplicates, at most MAX_TECHNIQUES."""
    inv = investigation or {}
    texts = [str(s.get("id", "")) for s in inv.get("sources", []) if isinstance(s, dict)]
    texts += [str(e.get("ref_id", "")) for e in inv.get("evidence", []) if isinstance(e, dict)]
    texts += [str(inv.get("explanation", ""))] + [str(h) for h in inv.get("hypotheses", [])]
    found = []
    for t in texts:
        for tid in TECHNIQUE_ID.findall(t):
            if tid not in found:
                found.append(tid)
    return found[:MAX_TECHNIQUES]


def _alert_nodes(alert):
    """Nodes and edges that come from the alert itself (nothing invented)."""
    nodes = [{"id": alert["alert_id"], "label": "Alert",
              "props": {"rule": alert.get("rule_title", ""), "process": alert.get("process", "")}}]
    edges = []
    host, user, dst = alert.get("host"), alert.get("user"), alert.get("dst_ip")
    if host:
        nodes.append({"id": host, "label": "Host", "props": {}})
        edges.append({"from": alert["alert_id"], "to": host, "rel": "ON_HOST"})
    if user and host:
        nodes.append({"id": user, "label": "User", "props": {}})
        edges.append({"from": user, "to": host, "rel": "LOGGED_ON"})
    if dst and host:
        nodes.append({"id": dst, "label": "IP", "props": {}})
        edges.append({"from": host, "to": dst, "rel": "CONNECTED_TO"})
    return nodes, edges


def build_kg(alert, investigation=None, retriever=None):
    try:
        r = retriever or get_retriever()
        tids = technique_ids(investigation)
        if not alert or not tids:
            return None
        nodes, edges = _alert_nodes(alert)
        seen = {n["id"] for n in nodes}

        def add(node_id, label, props):
            if node_id not in seen:
                seen.add(node_id)
                nodes.append({"id": node_id, "label": label, "props": props})

        found = 0
        for tid in tids:
            try:
                p = r.technique_profile(tid, PER_KIND)
            except KeyError:
                continue                                   # unknown or retired id: skip it
            found += 1
            add(p["id"], "Technique", {"name": p.get("name", ""), "tactic": ", ".join(p.get("tactics", []))})
            edges.append({"from": alert["alert_id"], "to": p["id"], "rel": "USES_TECHNIQUE"})
            for key, (label, rel, to_technique) in RELATED.items():
                for item in p.get(key, [])[:PER_KIND]:
                    add(item["id"], label, {"name": item.get("name", "")})
                    a, b = (item["id"], p["id"]) if to_technique else (p["id"], item["id"])
                    edges.append({"from": a, "to": b, "rel": rel})
        if not found:
            return None
        return {"nodes": nodes, "edges": edges, "source": r.graph_status()}
    except Exception:                                      # never break the page: the caller uses the mock graph
        return None
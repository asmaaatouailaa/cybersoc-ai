"""Test with a fake embedder and a fake graph (no model download, no Neo4j needed).
Run: python tests/test_retriever.py"""
import json, sys, tempfile, hashlib
from pathlib import Path
import numpy as np
sys.path.insert(0, "src")
from cybersoc.rag.retriever import Retriever, QUERY_PREFIX

def emb(texts):
    out = []
    for t in texts:
        v = np.zeros(64, "float32")
        for w in t.lower().replace(QUERY_PREFIX.lower(), "").split():
            v[int(hashlib.md5(w.strip(".,").encode()).hexdigest(), 16) % 64] += 1
        out.append(v / (np.linalg.norm(v) or 1))
    return np.array(out)

chunks = [
 {"id": "T1003.001", "source": "a", "type": "technique", "text": "LSASS memory credential dumping", "meta": {"name": "LSASS Memory"}},
 {"id": "T1059.001", "source": "a", "type": "technique", "text": "PowerShell command execution", "meta": {"name": "PowerShell"}},
 {"id": "rule-1", "source": "s", "type": "sigma_rule", "text": "Sigma rule LSASS access procdump", "meta": {"techniques": ["T1003.001"]}},
 {"id": "CWE-79", "source": "c", "type": "weakness", "text": "cross site scripting", "meta": {}},
]
d = Path(tempfile.mkdtemp())
(d / "chunks.jsonl").write_text("\n".join(json.dumps(c) for c in chunks))
np.save(d / "vectors.npy", emb([c["text"] for c in chunks]))

class Sess:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def run(self, q, id, lim):
        if "DETECTS" in q: return [{"ident": "rule-1", "name": "LSASS access", "descr": ""}]
        if "Group" in q: return [{"ident": "G0016", "name": "APT29", "descr": "group"}]
        if "Mitigation" in q: return [{"ident": "M1043", "name": "Credential Access Protection", "descr": ""}]
        return []
class Drv:
    def session(self): return Sess()
class Broken:
    def session(self): raise ConnectionError("down")

r = Retriever(d, embedder=emb, driver=Drv())
q = "credential dumping from LSASS memory"
none = r.retrieve(q, "none"); assert none["context"] == "" and none["sources"] == []
vec = r.retrieve(q, "vector", 3); assert vec["sources"][0]["id"] == "T1003.001", vec
gr = r.retrieve(q, "graph", 5); ids = [s["id"] for s in gr["sources"]]
assert "G0016" in ids and "M1043" in ids, gr
hy = r.retrieve(q, "hybrid", 8); ids = [s["id"] for s in hy["sources"]]
assert "G0016" in ids and "T1003.001" in ids and len(ids) == len(set(ids)), hy
for res in (none, vec, gr, hy): assert set(res) >= {"context", "sources", "latency_ms"}
asked = r.retrieve("Which threat groups use LSASS memory credential dumping?", "hybrid", 3)
assert asked["sources"][0]["type"] == "group", asked        # the asked kind leads
asked_g = r.retrieve("Which threat groups use LSASS memory credential dumping?", "graph", 3)
assert asked_g["sources"][0]["type"] == "group", asked_g
cwe = r.retrieve("cross site scripting", "graph", 3)
assert cwe["sources"][0]["id"] == "CWE-79", cwe             # nothing to expand -> falls back to vector
from cybersoc.rag.retriever import clean_text
dirty = "[APT1](https://attack.mitre.org/groups/G0006) used <code>net</code> (Citation: Mandiant APT1)(Citation: X).\nSecond line."
assert clean_text(dirty) == "APT1 used net . Second line.", clean_text(dirty)
assert "http" not in hy["context"] and "Citation" not in hy["context"] and "\n[" in hy["context"]
missing = d / "no_snapshot.json.gz"
bad = Retriever(d, embedder=emb, driver=Broken(), snapshot=missing).retrieve(q, "hybrid", 3)
assert "warning" in bad and bad["sources"][0]["id"] == "T1003.001"
# ---- technique profile: description + related entities ----
prof = r.technique_profile("T1003.001")
assert prof["name"] == "LSASS Memory" and "credential dumping" in prof["description"], prof
assert [x["id"] for x in prof["groups"]] == ["G0016"] and [x["id"] for x in prof["mitigations"]] == ["M1043"], prof
assert [x["id"] for x in prof["rules"]] == ["rule-1"] and prof["software"] == [], prof
try: r.technique_profile("T9999"); raise SystemExit("should fail")
except KeyError: pass
try: r.technique_profile("CWE-79"); raise SystemExit("a weakness is not a technique")
except KeyError: pass
assert "warning" in Retriever(d, embedder=emb, driver=Broken(), snapshot=d / "none.json.gz").technique_profile("T1003.001")
# ---- renumbered techniques: old Sigma tags are mapped to the current id ----
d2 = Path(tempfile.mkdtemp())
(d2 / "chunks.jsonl").write_text((d / "chunks.jsonl").read_text()); np.save(d2 / "vectors.npy", np.load(d / "vectors.npy"))
(d2 / "technique_aliases.json").write_text(json.dumps({"T1003.001": "T1003.999"}))
ra = Retriever(d2, embedder=emb, driver=Drv())
assert ra.by_id["rule-1"]["meta"]["techniques"] == ["T1003.999"], ra.by_id["rule-1"]
(d2 / "technique_aliases.json").write_text(json.dumps({"T1003.001": "T1003.999", "T1086": "T1003.001"}))
rb2 = Retriever(d2, embedder=emb, driver=Drv())
assert rb2.technique_profile("T1086")["renamed_from"] == "T1086"
assert Retriever(d, embedder=emb, driver=Drv()).by_id["rule-1"]["meta"]["techniques"] == ["T1003.001"]   # no file: unchanged
# ---- snapshot: same facts without Neo4j ----
import gzip
snap = d / "graph_snapshot.json.gz"
rows = {"T1003.001": {"Group": [{"ident": "G0016", "name": "APT29", "descr": "[APT29](https://x.org) (Citation: Y) group"}],
                      "Mitigation": [{"ident": "M1043", "name": "Credential Access Protection", "descr": ""}]}}
with gzip.open(snap, "wt", encoding="utf-8") as f: json.dump({"version": 1, "techniques": rows}, f)
rs = Retriever(d, embedder=emb, graph="snapshot", snapshot=snap)
res = rs.retrieve(q, "hybrid", 8); ids = [s["id"] for s in res["sources"]]
assert "G0016" in ids and "warning" not in res and rs.graph_status() == "snapshot", res
assert "Citation" not in res["context"] and "http" not in res["context"]
res = rs.retrieve("Which threat groups use LSASS memory credential dumping?", "hybrid", 3)
assert res["sources"][0]["id"] == "G0016", res
# Neo4j down + snapshot present: automatic switch, no warning
rb = Retriever(d, embedder=emb, driver=Broken(), snapshot=snap)
res = rb.retrieve(q, "hybrid", 8)
assert "warning" not in res and "G0016" in [s["id"] for s in res["sources"]] and rb.graph_status() == "snapshot", res
# graph="off" and a missing snapshot -> vector only with a warning
assert "warning" in Retriever(d, embedder=emb, graph="off").retrieve(q, "hybrid", 3)
assert "warning" in Retriever(d, embedder=emb, graph="snapshot", snapshot=missing).retrieve(q, "graph", 3)
assert Retriever(d, embedder=emb, graph="snapshot", snapshot=missing).graph_status() == "none"
try: r.retrieve(q, "bogus"); raise SystemExit("should fail")
except ValueError: pass
print("all retriever tests passed"); print(hy["context"])
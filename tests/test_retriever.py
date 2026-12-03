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
bad = Retriever(d, embedder=emb, driver=Broken()).retrieve(q, "hybrid", 3)
assert "warning" in bad and bad["sources"][0]["id"] == "T1003.001"
try: r.retrieve(q, "bogus"); raise SystemExit("should fail")
except ValueError: pass
print("all retriever tests passed"); print(hy["context"])
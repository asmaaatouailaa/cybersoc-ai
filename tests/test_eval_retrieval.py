"""Checks the scoring logic with a fake index. Run: python tests/test_eval_retrieval.py"""
import json, sys, tempfile, hashlib
from pathlib import Path
import numpy as np
sys.path.insert(0, "src"); sys.path.insert(0, "scripts/eval")
from cybersoc.rag.retriever import Retriever, QUERY_PREFIX
import eval_retrieval as E

def emb(texts):
    out = []
    for t in texts:
        v = np.zeros(64, "float32")
        for w in t.lower().replace(QUERY_PREFIX.lower(), "").split():
            v[int(hashlib.md5(w.strip(".,").encode()).hexdigest(), 16) % 64] += 1
        out.append(v / (np.linalg.norm(v) or 1))
    return np.array(out)

chunks = [
 {"id": "T1685.005", "source": "a", "type": "technique", "text": "clear windows event logs", "meta": {"name": "Clear"}},
 {"id": "T1003.001", "source": "a", "type": "technique", "text": "lsass memory credential dumping", "meta": {"name": "LSASS"}},
 {"id": "rule-old", "source": "s", "type": "sigma_rule", "text": "sigma rule wevtutil clear event logs", "meta": {"techniques": ["T1070.001"]}},
 {"id": "CWE-79", "source": "c", "type": "weakness", "text": "cross site scripting reflected page", "meta": {}},
]
d = Path(tempfile.mkdtemp())
(d / "chunks.jsonl").write_text("\n".join(json.dumps(c) for c in chunks)); np.save(d / "vectors.npy", emb([c["text"] for c in chunks]))
class Sess:
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def run(self, q, id, lim): return []
class Drv:
    def session(self): return Sess()
r = Retriever(d, embedder=emb, driver=Drv())
qs = [
 {"qid": "Q1", "type": "alert", "question": "clear windows event logs", "expected": ["T1070.001", "T1685.005"]},
 {"qid": "Q2", "type": "cwe", "question": "cross site scripting reflected page", "expected": ["CWE-79"]},
 {"qid": "Q3", "type": "relation", "question": "wevtutil clear event logs rule", "expected": ["T1070.001"], "hit_type": "sigma_rule"},
 {"qid": "Q4", "type": "alert", "question": "something about lsass memory", "expected": ["T9999"]},
]
rows = E.evaluate(r, qs, ("none", "vector"), (1, 3))
rk = {(x["qid"], x["mode"]): x["rank"] for x in rows}
assert rk[("Q1", "vector")] in (1, 2)              # new id or old-tag rule both count
assert rk[("Q2", "vector")] == 1
assert rk[("Q3", "vector")] == 1                   # rule tagged with the OLD id still matches, and only rules count
assert rk[("Q4", "vector")] is None                # wrong expected -> miss
assert all(rk[(q, "none")] is None for q in ("Q1", "Q2", "Q3", "Q4"))
o, t = E.summarize(rows, ("none", "vector"), (1, 3))
assert o["none"]["recall@3"] == 0 and o["vector"]["recall@3"] == 0.75
assert "recall@3" in E.to_markdown(o, t, (1, 3))
print("eval tests passed")
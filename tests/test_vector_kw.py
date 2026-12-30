"""Tests for the keyword search and the vector_kw mode (tiny index, fake embedder: no model, no Neo4j).
Run:  python tests/test_vector_kw.py
"""
import json
import sys
import tempfile
from pathlib import Path

import numpy as np

sys.path.insert(0, "src")
from cybersoc.rag.lexical import LexicalIndex, query_tokens
from cybersoc.rag.retriever import Retriever, MODES


def norm(v):
    v = np.array(v, dtype="float32")
    return v / np.linalg.norm(v)


CHUNKS = [
    {"id": "R_akagi", "source": "sigmahq", "type": "sigma_rule",
     "text": "Sigma rule: HackTool UACMe Akagi Execution. Detects akagi.exe used for UAC bypass.",
     "meta": {"techniques": ["T1548.002"]}},
    {"id": "R_sysmon", "source": "sigmahq", "type": "sigma_rule",
     "text": "Sigma rule: Sysmon Configuration Update. Detects updates to the Sysmon configuration.",
     "meta": {"techniques": ["T1685"]}},
    {"id": "T1059", "source": "mitre-attack", "type": "technique",
     "text": "Command and Scripting Interpreter. Adversaries abuse interpreters to execute commands.",
     "meta": {"name": "Command and Scripting Interpreter", "tactics": ["execution"]}},
]
# the fake embedding puts the query next to the Sysmon rule, as the real model did
VEC = {"R_akagi": [0, 1, 0], "R_sysmon": [1, 0.1, 0], "T1059": [0, 0, 1]}


def make_index(d):
    d = Path(d)
    with open(d / "chunks.jsonl", "w", encoding="utf-8") as f:
        for c in CHUNKS:
            f.write(json.dumps(c) + "\n")
    np.save(d / "vectors.npy", np.stack([norm(VEC[c["id"]]) for c in CHUNKS]))


def embedder(texts):
    return np.stack([norm([1, 0.1, 0]) for _ in texts])


def test_tokens():
    assert query_tokens("Sysmon process creation. process: C:\\Tools\\Akagi.exe. command line: Akagi.exe 58") \
        == ["process", "tools", "akagi", "exe", "command", "line", "akagi", "exe"]
    assert "sysmon" not in query_tokens("Sysmon process creation. process: x.exe")
    assert query_tokens("") == []


def test_lexical_finds_exact_name():
    idx = LexicalIndex(CHUNKS)
    q = "Sysmon process creation. process: C:\\Tools\\Akagi.exe. command line: Akagi.exe 58 cmd.exe"
    assert idx.top(q, 3)[0][0] == "R_akagi"
    assert idx.top("zzzz qqqq", 3) == []


def test_modes():
    assert "vector_kw" in MODES and MODES[:4] == ("none", "vector", "graph", "hybrid")


def test_vector_kw_beats_vector():
    q = "Sysmon process creation. process: C:\\Tools\\Akagi.exe. command line: Akagi.exe 58 cmd.exe"
    with tempfile.TemporaryDirectory() as d:
        make_index(d)
        r = Retriever(index_dir=d, embedder=embedder, graph="off")
        vec = [s["id"] for s in r.retrieve(q, "vector", 3)["sources"]]
        kw = r.retrieve(q, "vector_kw", 3)
        assert vec[0] == "R_sysmon" and vec.index("R_akagi") > 0          # vector alone ranks it below
        assert [s["id"] for s in kw["sources"]][0] == "R_akagi"           # fused list puts it first
        assert "warning" not in kw and kw["context"].startswith("[1] (sigma_rule R_akagi)")
        assert set(kw["sources"][0]) == {"id", "type", "score"}
        assert r.retrieve("x", "none", 3)["sources"] == []                # other modes unchanged


def test_unknown_mode_still_refused():
    with tempfile.TemporaryDirectory() as d:
        make_index(d)
        r = Retriever(index_dir=d, embedder=embedder, graph="off")
        try:
            r.retrieve("x", "nonsense", 3)
        except ValueError:
            return
        raise AssertionError("an unknown mode must raise ValueError")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
"""Hybrid retriever (Contract 2).

    from cybersoc.rag.retriever import Retriever
    r = Retriever()
    r.retrieve("credential dumping from LSASS", mode="hybrid", k=5)
    -> {"context": str, "sources": [{"id","type","score"}], "latency_ms": float}

Modes: none | vector | graph | hybrid | vector_kw
  none   : no context (baseline without memory)
  vector : cosine search in the BGE index (ATT&CK, CWE, Sigma)
  vector_kw : vector search fused (RRF) with a keyword search (BM25) on the same chunks. Finds rules that
           name the same program as the alert. No Neo4j needed.
  graph  : vector search finds the seed techniques, then Neo4j expands them
           (parent, detection rules, mitigations, groups, software)
  hybrid : vector hits + graph facts fused with Reciprocal Rank Fusion

Where the graph facts come from (graph="auto", the default):
  1. Neo4j, if it is running (settings in .env: NEO4J_PASSWORD, optional NEO4J_URI / NEO4J_USER)
  2. otherwise the snapshot file data/processed/graph/graph_snapshot.json.gz (same answers, no Neo4j needed)
  3. otherwise graph/hybrid fall back to vector and say so in "warning"
So teammates without Neo4j just need the repo files. Create the snapshot with
  python scripts/rag/export_graph_snapshot.py
Check the live graph:  python src/cybersoc/rag/retriever.py --check
"""
import argparse, gzip, json, os, re, time
from pathlib import Path
import numpy as np
try:
    from .kb_guard import verify_index
    from .lexical import LexicalIndex
except ImportError:
    from cybersoc.rag.kb_guard import verify_index
    from cybersoc.rag.lexical import LexicalIndex

ROOT = Path(__file__).resolve().parents[3]            # repo root, so it works from any folder
INDEX = ROOT / "data/processed/vector"
SNAPSHOT = ROOT / "data/processed/graph/graph_snapshot.json.gz"
MODEL = "BAAI/bge-small-en-v1.5"
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
MODES = ("none", "vector", "graph", "hybrid", "vector_kw")
SEED_TECHNIQUES = 3          # how many techniques the graph expands
PER_KIND = {"Rule": 4, "Mitigation": 3, "Group": 4, "Software": 4, "Parent": 2}
RRF_K = 60
KW_DEPTH = 50                # candidates taken from each of the two lists before fusing (vector_kw)
CTX_CHARS = 450              # max characters per context item

# One query per kind. Property names are the real ones in the graph (checked with --check):
# Technique/Mitigation/Group/Software use attack_id + name; Rule uses rule_id + title.
# Direction is ignored on purpose.
_T = "(t:Technique {attack_id: $id})"
_ROW = ("RETURN coalesce(x.attack_id, x.rule_id) AS ident, "
        "coalesce(x.name, x.title) AS name, "
        "left(coalesce(x.description, ''), 300) AS descr ORDER BY name LIMIT $lim")
GRAPH_QUERIES = {
    "Parent":     f"MATCH {_T} MATCH (t)-[:SUBTECHNIQUE_OF]-(x:Technique) {_ROW}",
    "Rule":       f"MATCH {_T} MATCH (t)-[:DETECTS]-(x:Rule) {_ROW}",
    "Mitigation": f"MATCH {_T} MATCH (t)-[:MITIGATES]-(x:Mitigation) {_ROW}",
    "Group":      f"MATCH {_T} MATCH (t)-[:USES]-(x:Group) {_ROW}",
    "Software":   f"MATCH {_T} MATCH (t)-[:USES]-(x:Software) {_ROW}",
}
# If the question names the kind of answer it wants, those graph results go first.
INTENT = [("Mitigation", re.compile(r"\bmitigat\w*", re.I)),
          ("Group", re.compile(r"\b(groups?|threat actors?|apt\d*)\b", re.I)),
          ("Software", re.compile(r"\b(malware|tools|software)\b", re.I)),
          ("Rule", re.compile(r"\b(sigma|detection rules?)\b", re.I))]
FOCUS_LIMIT = 10


def detect_intent(query):
    for kind, rx in INTENT:
        if rx.search(query):
            return kind
    return None


TYPE_NAME = {"Parent": "technique", "Rule": "sigma_rule", "Mitigation": "mitigation",
             "Group": "group", "Software": "software"}


_MD_LINK = re.compile(r"\[([^\]]+)\]\(https?://[^)]*\)")
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_TAGS = re.compile(r"</?(code|br|i|b)\s*/?>", re.I)


def clean_text(text):
    """ATT&CK descriptions carry markdown links, (Citation: ...) marks and html tags: remove them,
    and put the text on one line so each context item is one line."""
    text = _MD_LINK.sub(r"\1", text or "")
    text = _CITATION.sub("", text)
    text = _TAGS.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def _dedup(items):
    seen, out = set(), []
    for it in items:
        key = (it["type"], it["id"])
        if key not in seen:
            seen.add(key); out.append(it)
    return out


def _load_env():
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
        load_dotenv()
    except Exception:
        pass


def neo4j_driver():
    _load_env()
    from neo4j import GraphDatabase
    uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    user = os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME", "neo4j")
    return GraphDatabase.driver(uri, auth=(user, os.getenv("NEO4J_PASSWORD", "")),
                                connection_timeout=3, connection_acquisition_timeout=5)


class Neo4jGraph:
    name = "neo4j"

    def __init__(self, get_driver):
        self._get_driver = get_driver

    def rows(self, tid, kind, lim):
        with self._get_driver().session() as s:
            return [r.data() if hasattr(r, "data") else dict(r)
                    for r in s.run(GRAPH_QUERIES[kind], id=tid, lim=lim)]


class SnapshotGraph:
    """The same facts as Neo4j, read from a file made by scripts/rag/export_graph_snapshot.py."""
    name = "snapshot"

    def __init__(self, path):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            self.data = json.load(f)
        self.techniques = self.data["techniques"]

    def rows(self, tid, kind, lim):
        return self.techniques.get(tid, {}).get(kind, [])[:lim]


class Retriever:
    def __init__(self, index_dir=INDEX, embedder=None, driver=None, graph="auto", snapshot=SNAPSHOT):
        index_dir = Path(index_dir)
                # the real index must have integrity.json; small test indexes may go without it
        check = verify_index(index_dir, require_file=(index_dir.resolve() == Path(INDEX).resolve()))
        if not check["ok"]:
            raise RuntimeError("knowledge base integrity check failed: " + str(check["problems"][:3]))
        self.chunks = [json.loads(l) for l in open(index_dir / "chunks.jsonl", encoding="utf-8")]
        self.vectors = np.load(index_dir / "vectors.npy")
        assert len(self.chunks) == len(self.vectors), "index files do not match, rebuild the index"
        alias_file = index_dir / "technique_aliases.json"       # old ATT&CK id -> current id
        self.aliases = json.load(open(alias_file, encoding="utf-8")) if alias_file.exists() else {}
        if self.aliases:
            for c in self.chunks:
                m = c.get("meta") or {}
                if c["type"] == "sigma_rule" and m.get("techniques"):
                    m["techniques"] = sorted({self.aliases.get(t, t) for t in m["techniques"]})
        self.by_id = {c["id"]: c for c in self.chunks}
        self._embedder = embedder        # callable: list[str] -> np.ndarray (normalised)
        self._driver = driver
        self._graph_mode = graph          # auto | neo4j | snapshot | off
        self._snapshot_path = Path(snapshot) if snapshot else None
        self._graph = None                # chosen backend, decided on first use
        self._lexical = None              # keyword index, built on first use (vector_kw)

    # ---------- vector ----------
    def _embed(self, text):
        if self._embedder is None:
            from sentence_transformers import SentenceTransformer
            m = SentenceTransformer(MODEL)
            self._embedder = lambda texts: m.encode(texts, normalize_embeddings=True).astype("float32")
        return self._embedder([text])[0]

    def vector_search(self, query, k=5):
        scores = self.vectors @ self._embed(QUERY_PREFIX + query)
        top = np.argsort(-scores)[:k]
        return [{"id": self.chunks[i]["id"], "type": self.chunks[i]["type"],
                 "score": float(scores[i]), "text": self.chunks[i]["text"]} for i in top]

    def keyword_search(self, query, k=5):
        """BM25 over the chunk texts. Same item format as vector_search."""
        if self._lexical is None:
            self._lexical = LexicalIndex(self.chunks)
        return [{"id": cid, "type": self.by_id[cid]["type"], "score": float(sc),
                 "text": self.by_id[cid]["text"]} for cid, sc in self._lexical.top(query, k)]

    # ---------- graph ----------
    def _get_driver(self):
        if self._driver is None:
            self._driver = neo4j_driver()
        return self._driver

    def _snapshot_graph(self):
        if not self._snapshot_path or not self._snapshot_path.exists():
            raise FileNotFoundError("no graph snapshot; run scripts/rag/export_graph_snapshot.py")
        return SnapshotGraph(self._snapshot_path)

    def _pick_graph(self):
        mode = self._graph_mode
        if mode == "off":
            raise RuntimeError("graph disabled")
        if mode == "snapshot":
            return self._snapshot_graph()
        if mode == "neo4j" or self._driver is not None:       # a driver passed in is used as is
            return Neo4jGraph(self._get_driver)
        try:                                                  # auto: Neo4j if it answers, else the snapshot
            self._get_driver().verify_connectivity()
            return Neo4jGraph(self._get_driver)
        except Exception:
            self._driver = None
            return self._snapshot_graph()

    def _graph_rows(self, tid, kind, lim):
        if self._graph is None:
            self._graph = self._pick_graph()
        try:
            return self._graph.rows(tid, kind, lim)
        except Exception:
            if self._graph.name == "neo4j" and self._graph_mode == "auto":
                self._graph = self._snapshot_graph()          # Neo4j died while running: switch to the snapshot
                return self._graph.rows(tid, kind, lim)
            raise

    def graph_status(self):
        """'neo4j', 'snapshot' or 'none': where graph facts come from right now."""
        try:
            if self._graph is None:
                self._graph = self._pick_graph()
            return self._graph.name
        except Exception:
            return "none"

    def _seed_techniques(self, hits):
        seeds, seen = [], set()
        if hits and hits[0]["type"] == "weakness":      # a CWE question: nothing to expand in ATT&CK
            return []
        for h in hits:
            if h["type"] == "technique":
                cand = [h["id"]]
            elif h["type"] == "sigma_rule":
                cand = self.by_id.get(h["id"], {}).get("meta", {}).get("techniques", [])
            else:
                cand = []
            for t in cand:
                if t not in seen:
                    seen.add(t); seeds.append(t)
            if len(seeds) >= SEED_TECHNIQUES:
                break
        return seeds[:SEED_TECHNIQUES]

    def graph_expand(self, hits, focus=None):
        """Returns a ranked list of graph facts, each {id,type,score,text}."""
        out, seen = [], set()
        seeds = self._seed_techniques(hits)
        for rank, tid in enumerate(seeds):
            tname = self.by_id.get(tid, {}).get("meta", {}).get("name", "")
            for kind in GRAPH_QUERIES:
                lim = FOCUS_LIMIT if kind == focus else PER_KIND[kind]
                for row in self._graph_rows(tid, kind, lim):
                    ident = row["ident"]
                    if not ident or (kind, ident) in seen or ident == tid:
                        continue
                    seen.add((kind, ident))
                    text = clean_text(f"{kind} linked to {tid} {tname}: {row['name'] or ident}. {row['descr'] or ''}")
                    out.append({"id": str(ident), "type": TYPE_NAME[kind],
                                "score": 1.0 / (1 + rank), "text": text})
        if focus:       # stable: answers of the asked kind first, the rest keeps its order
            out.sort(key=lambda it: it["type"] != TYPE_NAME[focus])
        return out

    # ---------- one technique, everything we know ----------
    PROFILE_KINDS = {"Parent": "related_techniques", "Rule": "rules", "Mitigation": "mitigations",
                     "Group": "groups", "Software": "software"}

    def technique_profile(self, tid, limit=10):
        """Description + related entities of one ATT&CK technique (works with Neo4j or the snapshot).
        Old ids (T1086) are translated to the current one. Raises KeyError for an unknown technique.
        Note: the graph has no CVE/KEV -> technique links, so there are none here."""
        old = tid
        tid = self.aliases.get(tid, tid)
        chunk = self.by_id.get(tid)
        if not chunk or chunk["type"] != "technique":
            raise KeyError(tid)
        meta = chunk.get("meta") or {}
        out = {"id": tid, "name": meta.get("name", ""), "tactics": meta.get("tactics", []),
               "description": clean_text(chunk["text"])}
        if old != tid:
            out["renamed_from"] = old
        try:
            for kind, key in self.PROFILE_KINDS.items():
                rows = self._graph_rows(tid, kind, max(1, min(limit, FOCUS_LIMIT)))
                out[key] = [{"id": r["ident"], "name": r["name"]} for r in rows if r.get("ident")]
        except Exception as e:
            out["warning"] = f"graph unavailable ({type(e).__name__}); no related entities"
            for key in self.PROFILE_KINDS.values():
                out.setdefault(key, [])
        return out

    # ---------- main entry ----------
    def retrieve(self, query, mode="hybrid", k=5):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        t0 = time.perf_counter()
        warning, items = None, []
        if mode == "vector_kw":
            depth = max(k, KW_DEPTH)
            items = self._rrf(self.vector_search(query, k=depth), self.keyword_search(query, k=depth))[:k]
        elif mode != "none":
            vec = self.vector_search(query, k=max(k, 10))
            if mode == "vector":
                items = vec[:k]
            else:
                try:
                    focus = detect_intent(query)
                    graph = self.graph_expand(vec, focus)
                    lead = [g for g in graph if focus and g["type"] == TYPE_NAME[focus]][:max(1, k // 2 + 1)]
                    if mode == "graph":
                        if not graph:                      # nothing to expand (e.g. a CWE question)
                            items = vec[:k]
                        else:
                            seed = [h for h in vec if h["type"] == "technique"][:1]   # anchor technique
                            items = _dedup(lead + seed + graph)[:k]
                    else:
                        items = _dedup(lead + self._rrf(vec, graph))[:k]
                except Exception as e:           # Neo4j down, wrong password, schema...
                    warning = f"graph unavailable ({type(e).__name__}); used vector only"
                    items = vec[:k]
        ctx = "\n".join(f"[{i+1}] ({it['type']} {it['id']}) {clean_text(it['text'])[:CTX_CHARS]}"
                        for i, it in enumerate(items))
        res = {"context": ctx,
               "sources": [{"id": it["id"], "type": it["type"], "score": round(it["score"], 4)}
                           for it in items],
               "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}
        if warning:
            res["warning"] = warning
        return res

    @staticmethod
    def _rrf(a, b):
        fused, keep = {}, {}
        for lst in (a, b):
            for rank, it in enumerate(lst):
                key = (it["type"], it["id"])
                fused[key] = fused.get(key, 0.0) + 1.0 / (RRF_K + rank + 1)
                keep.setdefault(key, it)
        order = sorted(fused, key=lambda x: -fused[x])
        return [dict(keep[x], score=fused[x]) for x in order]


def check_graph():
    """Prints what the graph really contains, so the queries can be verified."""
    with neo4j_driver().session() as s:
        for label in ("Technique", "Rule", "Mitigation", "Group", "Software"):
            row = s.run(f"MATCH (n:{label}) RETURN keys(n) AS k LIMIT 1").single()
            print(f"{label:11} properties:", row["k"] if row else "NO NODES")
        for tid in ("T1003.001", "T1059.001"):
            print(tid)
            for kind, q in GRAPH_QUERIES.items():
                n = len(list(s.run(q, id=tid, lim=50)))
                print(f"   {kind:11} {n} rows")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="inspect the Neo4j graph")
    ap.add_argument("--query")
    ap.add_argument("--mode", default="hybrid", choices=MODES)
    ap.add_argument("--k", type=int, default=5)
    a = ap.parse_args()
    if a.check:
        check_graph()
    elif a.query:
        res = Retriever().retrieve(a.query, a.mode, a.k)
        print(json.dumps({k: v for k, v in res.items() if k != "context"}, indent=1))
        print(res["context"])
    else:
        ap.print_help()
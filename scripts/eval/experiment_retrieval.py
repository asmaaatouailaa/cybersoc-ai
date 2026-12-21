"""Compare retrieval variants on the TRAIN split (val and test are not allowed here).

Run (project root):
    python scripts/eval/experiment_retrieval.py

Variants (all use the same alerts and the same gold, scored like diagnose_retrieval.py):
  A baseline       today's query, vector search
  B noprefix       same query without the leading "Sysmon <event>." (it pulls rules ABOUT Sysmon)
  C bm25           keyword search (BM25) over the chunk texts, query = the field values only
  D rrf(A,C)       reciprocal-rank fusion of vector (baseline query) and BM25
  E rrf(B,C)       reciprocal-rank fusion of vector (no prefix) and BM25
  F vector_kw      the real retriever mode (needs the lexical.py change): what the code will actually return

The label is used only to score. Nothing here changes the index, the retriever or any data file.
Output: results/retrieval_experiment_<split>.md
"""
import argparse, json, math, re, sys
from collections import Counter, defaultdict
from pathlib import Path

CUTS = (1, 3, 5, 10, 20)
TOKEN = re.compile(r"[a-z0-9]+")


def tokens(text):
    return [t for t in TOKEN.findall(str(text).lower()) if len(t) >= 3]


class BM25:
    def __init__(self, texts_by_id, k1=1.5, b=0.75):
        self.k1, self.b = k1, b
        self.len, self.post = {}, defaultdict(list)
        for cid, text in texts_by_id.items():
            tf = Counter(tokens(text))
            self.len[cid] = sum(tf.values())
            for t, f in tf.items():
                self.post[t].append((cid, f))
        self.N = len(self.len)
        self.avg = sum(self.len.values()) / max(self.N, 1)

    def top(self, query_tokens, n=50):
        score = defaultdict(float)
        for t in set(query_tokens):
            posts = self.post.get(t)
            if not posts:
                continue
            idf = math.log(1 + (self.N - len(posts) + 0.5) / (len(posts) + 0.5))
            for cid, f in posts:
                denom = f + self.k1 * (1 - self.b + self.b * self.len[cid] / self.avg)
                score[cid] += idf * f * (self.k1 + 1) / denom
        return [c for c, _ in sorted(score.items(), key=lambda x: -x[1])[:n]]


def rrf(lists, weights=None, n=50, c=60):
    weights = weights or [1.0] * len(lists)
    score = defaultdict(float)
    for lst, w in zip(lists, weights):
        for r, cid in enumerate(lst, 1):
            score[cid] += w / (c + r)
    return [cid for cid, _ in sorted(score.items(), key=lambda x: -x[1])[:n]]


def strip_prefix(query):
    """'Sysmon process creation. process: ...' -> 'process: ...'"""
    return re.sub(r"^Sysmon [^.]*\.\s*", "", query)


def lexical_tokens(row, parse_fields, FIELDS):
    raw = " ".join(str(row["raw_log"]).split())
    f = parse_fields(raw)
    return tokens(" ".join(f[k] for k, _ in FIELDS if f.get(k)))


def gold_rank(ids, gold, by_id):
    for i, cid in enumerate(ids, 1):
        c = by_id.get(cid) or {}
        keys = {cid}
        if c.get("type") == "sigma_rule":
            keys |= set((c.get("meta") or {}).get("techniques", []) or [])
        if gold in keys:
            return i
    return None


def evaluate(rows, variants, by_id):
    res = {name: [] for name in variants}
    for row in rows:
        for name, fn in variants.items():
            res[name].append(gold_rank(fn(row), row["mitre_technique"], by_id))
    return res


def table(res, n_rows):
    L = ["| variant | " + " | ".join(f"top {c}" for c in CUTS) + " |", "|---|" + "---|" * len(CUTS)]
    for name, ranks in res.items():
        cells = [f"{sum(1 for r in ranks if r is not None and r <= c) / n_rows:.2f}" for c in CUTS]
        L.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/eval/soc_alerts_labeled.jsonl")
    ap.add_argument("--split", default="train", choices=("train", "val"))   # test is deliberately not allowed
    ap.add_argument("--max-chars", type=int, default=1500)
    a = ap.parse_args()
    sys.path.insert(0, "src")
    sys.path.insert(0, str(Path(__file__).parent))
    from cybersoc.rag.retriever import Retriever, MODES
    from precompute_contexts import make_query, parse_fields, FIELDS
    rows = [json.loads(l) for l in open(a.data, encoding="utf-8") if l.strip()]
    rows = [r for r in rows if r["split"] == a.split and r["verdict"] == "true_positive"]
    ret = Retriever()
    ret.retrieve("warm up", "vector", 1)
    by_id = ret.by_id
    bm = BM25({cid: c.get("text", "") for cid, c in by_id.items()})

    def vec(q):
        return [s["id"] for s in ret.retrieve(q, "vector", 50)["sources"]]

    def A(row): return vec(make_query(row, a.max_chars, "fields"))
    def B(row): return vec(strip_prefix(make_query(row, a.max_chars, "fields")))
    def C(row): return bm.top(lexical_tokens(row, parse_fields, FIELDS))
    def D(row): return rrf([A(row), C(row)])
    def E(row): return rrf([B(row), C(row)])

    variants = {"A baseline": A, "B noprefix": B, "C bm25": C, "D rrf(A,C)": D, "E rrf(B,C)": E}
    if "vector_kw" in MODES:
        def F(row):
            return [s["id"] for s in ret.retrieve(make_query(row, a.max_chars, "fields"), "vector_kw", 50)["sources"]]
        variants["F vector_kw"] = F
    res = evaluate(rows, variants, by_id)
    md = (f"## Retrieval variants ({a.split} split, {len(rows)} true-positive alerts)\n\n"
          "Share of alerts whose gold technique is in the top k.\n\n" + table(res, len(rows)) + "\n")
    Path("results").mkdir(exist_ok=True)
    Path(f"results/retrieval_experiment_{a.split}.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
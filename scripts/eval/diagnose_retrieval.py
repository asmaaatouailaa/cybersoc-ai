"""Why does retrieval miss the gold technique? Works on the TRAIN split (never test).

Run (project root):
    python scripts/eval/diagnose_retrieval.py
    python scripts/eval/diagnose_retrieval.py --mode graph --query-style raw

For every true-positive alert of the chosen split it asks the retriever for the top N (default 50) and records
the rank at which the gold technique first appears (exact id; a Sigma rule counts if one of its techniques is the
gold). It then sorts the misses into causes:

  not_in_index   the gold id is not in the knowledge base at all (renumbered ATT&CK id, or never indexed)
  found_6_to_N   in the top N but not in the top 5  -> a bigger k or a reranker could catch it
  not_found      not in the top N                    -> the query or the chunks do not carry the signal

Outputs
    results/retrieval_diag_<split>.csv   one row per alert (rank, cause, top 5 returned)
    results/retrieval_diag_<split>.md    recall@k table, causes, worst techniques, worst event types

The label is only used to score, never to build the query (make_query reads raw_log only).
"""
import argparse, csv, json, re, sys
from collections import Counter, defaultdict
from pathlib import Path

CUTS = (1, 3, 5, 10, 20, 50)


def covered_ids(by_id):
    """Every technique id the knowledge base can return: chunk ids plus techniques named by Sigma rules."""
    ids = set(by_id)
    for c in by_id.values():
        ids |= set((c.get("meta") or {}).get("techniques", []) or [])
    return ids


def keys_of(src, by_id):
    keys = {src["id"]}
    if src.get("type") == "sigma_rule":
        keys |= set(((by_id.get(src["id"]) or {}).get("meta") or {}).get("techniques", []) or [])
    return keys


def rank_of(sources, gold, by_id):
    """1-based rank of the first source that carries the gold technique, or None."""
    for i, s in enumerate(sources, 1):
        if gold in keys_of(s, by_id):
            return i
    return None


def cause(rank, gold, covered, k, n):
    if rank is not None and rank <= k:
        return "hit"
    if gold not in covered:
        return "not_in_index"
    if rank is not None:
        return f"found_{k + 1}_to_{n}"
    return "not_found"


def event_type(raw):
    m = re.search(r"EventID=(\d+)", raw)
    return m.group(1) if m else "?"


def diagnose(rows, retrieve, by_id, make_query, mode, k, n, max_chars, style):
    covered = covered_ids(by_id)
    out = []
    for row in rows:
        q = make_query(row, max_chars, style)
        res = retrieve(q, mode, n)
        sources = res["sources"]
        gold = row["mitre_technique"]
        r = rank_of(sources, gold, by_id)
        out.append({"alert_id": row["id"], "gold": gold, "event": event_type(str(row["raw_log"])),
                    "rank": r if r is not None else "", "cause": cause(r, gold, covered, k, n),
                    "top5": " | ".join(f"{s['id']}({s.get('type', '?')})" for s in sources[:5])})
    return out


def report(out, mode, style, split, k, n):
    N = len(out)
    ranks = [o["rank"] for o in out]
    L = [f"## Retrieval diagnosis ({split} split, mode {mode}, query {style}, {N} true-positive alerts)", "",
         "### Recall at k (gold technique in the top k)", "", "| k | alerts | share |", "|---|---|---|"]
    for c in CUTS:
        if c > n:
            continue
        h = sum(1 for r in ranks if r != "" and r <= c)
        L.append(f"| {c} | {h} | {h / N:.2f} |")
    L += ["", "### Why the misses (top %d)" % k, "", "| cause | alerts |", "|---|---|"]
    for c, v in Counter(o["cause"] for o in out if o["cause"] != "hit").most_common():
        L.append(f"| {c} | {v} |")
    by_t = defaultdict(lambda: [0, 0])
    by_e = defaultdict(lambda: [0, 0])
    for o in out:
        miss = o["cause"] != "hit"
        by_t[o["gold"]][0] += 1; by_t[o["gold"]][1] += miss
        by_e[o["event"]][0] += 1; by_e[o["event"]][1] += miss
    L += ["", "### Techniques with the most misses", "", "| technique | alerts | missed |", "|---|---|---|"]
    for t, (a, m) in sorted(by_t.items(), key=lambda x: -x[1][1])[:12]:
        if m:
            L.append(f"| {t} | {a} | {m} |")
    L += ["", "### Misses by Sysmon event id", "", "| event id | alerts | missed |", "|---|---|---|"]
    for e, (a, m) in sorted(by_e.items(), key=lambda x: -x[1][1]):
        L.append(f"| {e} | {a} | {m} |")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/eval/soc_alerts_labeled.jsonl")
    ap.add_argument("--split", default="train", choices=("train", "val"))   # test is deliberately not allowed
    ap.add_argument("--mode", default="vector", choices=("vector", "graph", "hybrid"))
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--depth", type=int, default=50, help="how deep to look for the gold technique")
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--query-style", default="fields", choices=("fields", "raw"))
    ap.add_argument("--show", nargs="+", default=[], help="alert ids: print the top 10 with technique tags and text")
    a = ap.parse_args()
    sys.path.insert(0, "src")
    sys.path.insert(0, str(Path(__file__).parent))
    from cybersoc.rag.retriever import Retriever
    from precompute_contexts import make_query
    rows = [json.loads(l) for l in open(a.data, encoding="utf-8") if l.strip()]
    rows = [r for r in rows if r["split"] == a.split and r["verdict"] == "true_positive"]
    ret = Retriever()
    ret.retrieve("warm up", "vector", 1)
    if a.show:
        every = [json.loads(l) for l in open(a.data, encoding="utf-8") if l.strip()]
        for row in (r for r in every if r["id"] in a.show):
            print(f"\n=== {row['id']}  gold {row.get('mitre_technique')}  split {row['split']}")
            print("query:", make_query(row, a.max_chars, a.query_style)[:400])
            for i, s in enumerate(ret.retrieve(make_query(row, a.max_chars, a.query_style), a.mode, 10)["sources"], 1):
                c = ret.by_id.get(s["id"]) or {}
                tags = (c.get("meta") or {}).get("techniques") or [s["id"]]
                mark = "  <-- gold" if row.get("mitre_technique") in keys_of(s, ret.by_id) else ""
                print(f"{i:>2}. {s.get('type', '?'):<12} {','.join(tags)[:40]:<40} {str(c.get('text', ''))[:70]!r}{mark}")
        return
    out = diagnose(rows, ret.retrieve, ret.by_id, make_query, a.mode, a.k, a.depth, a.max_chars, a.query_style)
    Path("results").mkdir(exist_ok=True)
    stem = f"results/retrieval_diag_{a.split}"
    with open(stem + ".csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader(); w.writerows(out)
    md = report(out, a.mode, a.query_style, a.split, a.k, a.depth)
    Path(stem + ".md").write_text(md, encoding="utf-8")
    print(md)
    print(f"written: {stem}.md and {stem}.csv")


if __name__ == "__main__":
    main()
"""Measures the retriever: recall@k, MRR and latency for none / vector / graph / hybrid.

Run (from the project root, Neo4j running):
    python scripts/eval/eval_retrieval.py
Outputs: results/retrieval_eval.md (tables for the README), results/retrieval_eval.csv (every question).

How a result is judged
  - A retrieved item "matches" a question if its id is in the question's `expected` list, or it is a Sigma rule
    tagged with one of the expected techniques (old and new technique ids are both accepted).
  - Questions of kind "rule" only count Sigma rules.
  - recall@k = share of questions with a match in the top k; MRR = mean of 1/rank of the first match (top 10).
  - Relation questions with groups/mitigations/tools accept ANY entity from the correct list (lenient).
"""
import argparse, csv, json, statistics, sys
from pathlib import Path
sys.path.insert(0, "src")
from cybersoc.rag.retriever import Retriever, MODES


def keys_of(retriever, src):
    keys = {src["id"]}
    if src["type"] == "sigma_rule":
        keys |= set(retriever.by_id.get(src["id"], {}).get("meta", {}).get("techniques", []))
    return keys


def first_hit_rank(retriever, q, sources):
    exp = set(q["expected"])
    for i, s in enumerate(sources, 1):
        if q.get("hit_type") and s["type"] != q["hit_type"]:
            continue
        if keys_of(retriever, s) & exp:
            return i
    return None


def evaluate(retriever, questions, modes=MODES, ks=(1, 3, 5, 10)):
    rows = []
    kmax = max(ks)
    retriever.retrieve("warm up", "vector", 1)          # load the model before timing
    for q in questions:
        for mode in modes:
            res = retriever.retrieve(q["question"], mode, kmax)
            rank = first_hit_rank(retriever, q, res["sources"])
            rows.append({"qid": q["qid"], "type": q["type"], "mode": mode, "rank": rank,
                         "latency_ms": res["latency_ms"], "fallback": "warning" in res,
                         "top5": " ".join(s["id"][:12] for s in res["sources"][:5]),
                         "question": q["question"]})
    return rows


def summarize(rows, modes=MODES, ks=(1, 3, 5, 10)):
    def agg(sub):
        n = len(sub) or 1
        out = {f"recall@{k}": sum(1 for r in sub if r["rank"] and r["rank"] <= k) / n for k in ks}
        out["MRR"] = sum(1 / r["rank"] for r in sub if r["rank"]) / n
        lat = sorted(r["latency_ms"] for r in sub)
        out["p50_ms"] = statistics.median(lat) if lat else 0
        out["p95_ms"] = lat[min(len(lat) - 1, int(0.95 * len(lat)))] if lat else 0
        out["n"] = len(sub)
        out["fallbacks"] = sum(1 for r in sub if r["fallback"])
        return out
    overall = {m: agg([r for r in rows if r["mode"] == m]) for m in modes}
    types = sorted({r["type"] for r in rows})
    by_type = {t: {m: agg([r for r in rows if r["mode"] == m and r["type"] == t]) for m in modes} for t in types}
    return overall, by_type


def to_markdown(overall, by_type, ks=(1, 3, 5, 10)):
    L = ["## Retrieval evaluation", "", "### All questions", "",
         "| mode | " + " | ".join(f"recall@{k}" for k in ks) + " | MRR | latency p50 (ms) | latency p95 (ms) |",
         "|---|" + "---|" * (len(ks) + 3)]
    for m, a in overall.items():
        L.append(f"| {m} | " + " | ".join(f"{a[f'recall@{k}']:.2f}" for k in ks) +
                 f" | {a['MRR']:.2f} | {a['p50_ms']:.0f} | {a['p95_ms']:.0f} |")
    n = next(iter(overall.values()))["n"]
    L += ["", f"{n} questions. ", ""]
    fb = sum(a["fallbacks"] for m, a in overall.items() if m in ("graph", "hybrid"))
    if fb:
        L += [f"**Warning: {fb} graph/hybrid calls fell back to vector (Neo4j problem). Fix and rerun before using these numbers.**", ""]
    kk = 5 if 5 in ks else ks[-1]
    L += [f"### By question type (recall@{kk} / MRR)", "",
          "| type | n | " + " | ".join(overall) + " |", "|---|---|" + "---|" * len(overall)]
    for t, d in by_type.items():
        L.append(f"| {t} | {next(iter(d.values()))['n']} | " +
                 " | ".join(f"{d[m][f'recall@{kk}']:.2f} / {d[m]['MRR']:.2f}" for m in overall) + " |")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--questions", default="data/eval/retrieval_questions.jsonl")
    ap.add_argument("--out", default="results/retrieval_eval.md")
    ap.add_argument("--csv", default="results/retrieval_eval.csv")
    ap.add_argument("--modes", nargs="+", default=list(MODES), choices=MODES)
    a = ap.parse_args()
    questions = [json.loads(l) for l in open(a.questions, encoding="utf-8") if l.strip()]
    rows = evaluate(Retriever(), questions, a.modes)
    overall, by_type = summarize(rows, a.modes)
    md = to_markdown(overall, by_type)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(md, encoding="utf-8")
    with open(a.csv, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(md)
    print(f"details per question: {a.csv}")


if __name__ == "__main__":
    main()
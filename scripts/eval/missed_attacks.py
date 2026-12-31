"""Attacks (true positives) that the new model does not call true_positive, and what the old model said.
Reads saved predictions only (no model, no Neo4j). For Lina: which attacks, which wrong verdict, same for adv?

Run (project root):
    python scripts/eval/missed_attacks.py --split val
    (defaults: new model = results/e3_ctx, old model = results/e3, mode none for both)

Output: results/missed_attacks_<split>.csv and a table on screen.
"""
import argparse, csv, json
from collections import Counter
from pathlib import Path


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]


def verdicts(directory, mode, split):
    return {p["alert_id"]: (p.get("verdict") or "(none)")
            for p in load(Path(directory) / f"predictions_{mode}_{split}.jsonl")}


def missed(rows, new, old):
    out = []
    for r in rows:
        if r["verdict"] != "true_positive":
            continue
        n, o = new.get(r["id"]), old.get(r["id"])
        if n is not None and n != "true_positive":
            out.append({"alert_id": r["id"], "gold_technique": r["mitre_technique"], "new_verdict": n,
                        "old_verdict": o or "(missing)", "old_also_misses": o != "true_positive"})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="val", choices=("train", "val", "test"))
    ap.add_argument("--new-dir", default="results/e3_ctx")
    ap.add_argument("--new-mode", default="none")
    ap.add_argument("--old-dir", default="results/e3")
    ap.add_argument("--old-mode", default="none")
    ap.add_argument("--data", default="data/eval/soc_alerts_labeled.jsonl")
    a = ap.parse_args()
    rows = [r for r in load(a.data) if r["split"] == a.split]
    out = missed(rows, verdicts(a.new_dir, a.new_mode, a.split), verdicts(a.old_dir, a.old_mode, a.split))
    Path("results").mkdir(exist_ok=True)
    path = f"results/missed_attacks_{a.split}.csv"
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["alert_id", "gold_technique", "new_verdict", "old_verdict", "old_also_misses"])
        w.writeheader(); w.writerows(out)
    print(f"{'alert_id':<10}{'gold':<12}{'new model':<16}{'old model':<16}old also misses")
    for o in out:
        print(f"{o['alert_id']:<10}{o['gold_technique']:<12}{o['new_verdict']:<16}{o['old_verdict']:<16}{o['old_also_misses']}")
    print(f"\n{len(out)} attacks not called true_positive by the new model; the old model also misses "
          f"{sum(o['old_also_misses'] for o in out)} of them.")
    print("new model said:", dict(Counter(o["new_verdict"] for o in out)))
    print(f"written: {path}")


if __name__ == "__main__":
    main()
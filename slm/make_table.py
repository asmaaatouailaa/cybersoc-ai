"""Tableau de resultats : modeles, references, avec/sans label_confidence=low.
Usage (dans cybersoc-lina) :
  python make_table.py soc_alerts_labeled.jsonl --splits val test --attack enterprise-attack.json
Prend le dernier lancement COMPLET de chaque (modele, tag, split). Ecrit baseline_table.csv.
"""
import argparse
import csv
import json
import statistics
from collections import Counter
from pathlib import Path

from eval_harness_v5 import VERDICTS, load_attack_ids, norm, parse_answer


def metrics(golds, preds, attack_ids):
    n = len(golds)
    tp, fp, fn = Counter(), Counter(), Counter()
    invalid = tech_ok = tech_par = tech_n = cited = unknown = 0
    for g, p in zip(golds, preds):
        gv = g["verdict"]
        pv = norm(p["verdict"]) if p else None
        invalid += p is None
        if pv == gv:
            tp[gv] += 1
        else:
            fn[gv] += 1
            if pv in VERDICTS:
                fp[pv] += 1
        if p:
            guess = str(p.get("mitre_technique")).strip().upper()
            if gv == "true_positive":
                tech_n += 1
                truth = str(g["mitre_technique"]).strip().upper()
                tech_ok += guess == truth
                tech_par += guess.split(".")[0] == truth.split(".")[0]
            if guess != "NONE":
                cited += 1
                unknown += attack_ids is not None and guess not in attack_ids

    def rec(c):
        return tp[c] / (tp[c] + fn[c]) if tp[c] + fn[c] else 0.0

    def f1(c):
        prec = tp[c] / (tp[c] + fp[c]) if tp[c] + fp[c] else 0.0
        r = rec(c)
        return 2 * prec * r / (prec + r) if prec + r else 0.0

    pred_tp = tp["true_positive"] + fp["true_positive"]
    return {"n": n, "acc3": sum(tp.values()) / n,
            "macro_f1": statistics.mean(f1(c) for c in VERDICTS),
            "recall_tp": rec("true_positive"),
            "precision_tp": tp["true_positive"] / pred_tp if pred_tp else 0.0,
            "recall_fp": rec("false_positive"), "recall_benign": rec("benign"),
            "invalid": invalid / n, "technique_on_tp": tech_ok / tech_n if tech_n else None,
            "technique_parent_on_tp": tech_par / tech_n if tech_n else None,
            "bad_id_rate": unknown / cited if attack_ids is not None and cited else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--splits", nargs="+", default=["val"])
    ap.add_argument("--results", default="results/01_slm_benchmark")
    ap.add_argument("--tags", nargs="*", help="garder seulement ces tags ('' = sans tag)")
    ap.add_argument("--attack")
    ap.add_argument("--out", default="baseline_table.csv")
    ap.add_argument("--classical", help="ex. val=0.68,test=0.78 (modele classique de Soukaina)")
    args = ap.parse_args()

    with open(args.dataset, encoding="utf-8-sig") as f:
        data = {r["id"]: r for r in map(json.loads, filter(str.strip, f))}
    attack_ids = load_attack_ids(args.attack) if args.attack else None

    latest = {}
    for cfg_path in sorted(Path(args.results).glob("*/config.json"), key=lambda p: p.stat().st_mtime):
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        split, tag = cfg.get("split"), cfg.get("tag", "")
        size = sum(r.get("split") == split for r in data.values())
        if (split in args.splits and cfg.get("n_alerts") == size and (cfg_path.parent / "predictions.csv").exists()
                and (args.tags is None or tag in args.tags)):
            latest[(cfg["model"], tag, split)] = cfg_path.parent

    rows = []
    for split in args.splits:
        for subset in ("all", "sans_low"):
            keep = [r for r in data.values() if r.get("split") == split
                    and (subset == "all" or norm(r.get("label_confidence")) != "low")]
            if not keep:
                continue
            majority = Counter(r["verdict"] for r in keep).most_common(1)[0][0]
            rows.append({"split": split, "subset": subset, "modele": f"REFERENCE toujours {majority}", "tag": "",
                         **metrics(keep, [{"verdict": majority, "mitre_technique": "NONE"}] * len(keep), None)})
    for (model, tag, split), folder in sorted(latest.items()):
        with open(folder / "predictions.csv", newline="", encoding="utf-8") as f:
            pr = [r for r in csv.DictReader(f) if r["run"] == "1"]
        if any(r["id"] not in data for r in pr):
            print(f"Ignore (ids absents du dataset) : {folder.name}")
            continue
        speed = {}
        for k in ("ttft_s", "tokens_per_s"):
            vals = [float(r[k]) for r in pr if r.get(k) not in (None, "", "None")]
            speed[k] = statistics.median(vals) if vals else None
        for subset in ("all", "sans_low"):
            sel = [r for r in pr if subset == "all" or norm(data[r["id"]].get("label_confidence")) != "low"]
            rows.append({"split": split, "subset": subset, "modele": model, "tag": tag,
                         **metrics([data[r["id"]] for r in sel], [parse_answer(r["text"]) for r in sel], attack_ids),
                         **speed})

    rows.sort(key=lambda r: (r["split"], r["subset"], r["modele"].startswith("REF") is False, r["modele"], r["tag"]))
    cols = ["split", "subset", "modele", "tag", "n", "acc3", "macro_f1", "recall_tp", "precision_tp",
            "recall_fp", "recall_benign", "invalid", "technique_on_tp", "technique_parent_on_tp", "bad_id_rate", "ttft_s", "tokens_per_s"]
    with open(args.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows({c: r.get(c) for c in cols} for r in rows)

    fmt = lambda v: "" if v is None else (f"{v:.2f}" if isinstance(v, float) else str(v))
    print("| " + " | ".join(cols) + " |\n|" + "---|" * len(cols))
    for r in rows:
        print("| " + " | ".join(fmt(r.get(c)) for c in cols) + " |")
    if args.classical:
        print(f"\nReference modele classique (Soukaina), accuracy 3 classes : {args.classical}")
    print(f"\nTableau ecrit dans {args.out}. 1 alerte = {100 / max(1, rows[0]['n']):.1f} points sur la 1re ligne.")


if __name__ == "__main__":
    main()

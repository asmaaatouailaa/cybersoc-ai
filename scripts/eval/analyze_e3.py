"""E3 analysis: does the retrieval mode change the answers of the SLM? (reads the files of run_e3.py)

For each mode it reports verdict accuracy, macro-F1 and recall per class (with 95% intervals), the
technique found on the true positives, and, paired with mode none on the same alerts, a McNemar test
(exact) and a bootstrap interval for the macro-F1 difference. A mechanism table asks whether the context
really contained the right technique and whether the model used it.

    python scripts/eval/analyze_e3.py --split val
    python scripts/eval/analyze_e3.py --split test
Output: results/e3/e3_report_<split>.md and e3_overall_<split>.csv
"""
import argparse
import csv
import json
import math
import random
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODES = ("none", "vector", "graph", "hybrid")
VERDICTS = ("true_positive", "false_positive", "benign")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(b, c):
    """Two-sided exact p-value from the discordant pairs b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def f1_macro(golds, preds):
    scores = []
    for cls in VERDICTS:
        tp = sum(g == cls and p == cls for g, p in zip(golds, preds))
        fp = sum(g != cls and p == cls for g, p in zip(golds, preds))
        fn = sum(g == cls and p != cls for g, p in zip(golds, preds))
        scores.append(2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0)
    return sum(scores) / len(scores)


def recall(golds, preds, cls):
    n = sum(g == cls for g in golds)
    return (sum(g == cls and p == cls for g, p in zip(golds, preds)) / n) if n else float("nan")


def bootstrap_diff(golds, preds_a, preds_b, rounds=2000, seed=42):
    rng = random.Random(seed)
    n = len(golds)
    diffs = []
    for _ in range(rounds):
        idx = [rng.randrange(n) for _ in range(n)]
        g = [golds[i] for i in idx]
        diffs.append(f1_macro(g, [preds_b[i] for i in idx]) - f1_macro(g, [preds_a[i] for i in idx]))
    diffs.sort()
    return diffs[int(0.025 * rounds)], diffs[int(0.975 * rounds) - 1]


def load_predictions(directory, mode, split):
    path = Path(directory) / ("predictions_%s_%s.jsonl" % (mode, split))
    rows = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if not r.get("error"):
                    rows[r["alert_id"]] = r
    return rows


def load_contexts(path):
    contexts = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                contexts[(r["alert_id"], r["mode"])] = r.get("context") or ""
    return contexts


def load_aliases(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    for old, new in data.items():
        out[str(old).upper()] = {str(x).upper() for x in (new if isinstance(new, list) else [new])}
    return out


def norm_tech(value):
    return str(value or "").strip().upper()


def in_text(technique, text, exact):
    """Is the technique id (exact) or its parent id (family) written in the context?"""
    if not technique or technique == "NONE":
        return False
    base = technique.split(".")[0]
    pattern = (re.escape(technique) + r"(?!\d|\.\d)") if exact else (re.escape(base) + r"(?!\d)")
    return re.search(r"(?<![A-Z0-9])" + pattern, text.upper()) is not None


def fmt_ci(k, n):
    lo, hi = wilson(k, n)
    return "%.2f [%.2f-%.2f]" % (k / n if n else 0.0, lo, hi)


def analyse(args):
    alerts = {}
    with open(args.dataset, encoding="utf-8-sig") as f:
        for line in f:
            if line.strip():
                a = json.loads(line)
                if a.get("split") == args.split:
                    alerts[a["id"]] = a
    modes = [m for m in args.modes.split(",") if m]
    preds = {m: load_predictions(args.dir, m, args.split) for m in modes}
    missing = [m for m in modes if not preds[m]]
    if missing:
        raise SystemExit("No predictions for mode(s) %s in %s." % (", ".join(missing), args.dir))
    ids = [i for i in alerts if all(i in preds[m] for m in modes)]
    if not ids:
        raise SystemExit("No alert is present in all modes.")
    dropped = len(alerts) - len(ids)
    golds = [alerts[i]["verdict"] for i in ids]
    ver = {m: [(preds[m][i].get("verdict") or "invalid") for i in ids] for m in modes}
    tp_idx = [k for k, g in enumerate(golds) if g == "true_positive"]
    contexts = load_contexts(args.contexts) if Path(args.contexts).exists() else {}
    aliases = load_aliases(args.aliases)
    base = "none" if "none" in modes else modes[0]

    lines = ["# E3 report (%s split)" % args.split, "",
             "%d alerts per mode (%d true positives)%s. Dataset: %s" % (
                 len(ids), len(tp_idx), (", %d dropped (missing in some mode)" % dropped) if dropped else "", Path(args.dataset).name), ""]
    rows = []

    lines += ["## 1. Verdict quality", "",
              "| Mode | Accuracy (3 classes) | Macro-F1 | Recall true_positive | Recall false_positive | Recall benign | Invalid JSON |",
              "|---|---|---|---|---|---|---|"]
    for m in modes:
        correct = sum(g == p for g, p in zip(golds, ver[m]))
        invalid = sum(p == "invalid" for p in ver[m])
        r = [recall(golds, ver[m], c) for c in VERDICTS]
        rows.append({"mode": m, "n": len(ids), "accuracy": correct / len(ids), "macro_f1": f1_macro(golds, ver[m]),
                     "recall_tp": r[0], "recall_fp": r[1], "recall_benign": r[2], "invalid": invalid})
        lines.append("| %s | %s | %.2f | %.2f | %.2f | %.2f | %d |" % (
            m, fmt_ci(correct, len(ids)), f1_macro(golds, ver[m]), r[0], r[1], r[2], invalid))
    lines += ["", "Intervals are 95%% Wilson intervals. With %d alerts one alert is %.1f points." % (len(ids), 100.0 / len(ids)), ""]

    lines += ["## 2. Change compared with mode %s (same alerts, paired)" % base, "",
              "| Mode | Right in none, wrong here | Wrong in none, right here | McNemar p | Macro-F1 difference [95% bootstrap] |",
              "|---|---|---|---|---|"]
    for m in modes:
        if m == base:
            continue
        b = sum(g == pb and g != pm for g, pb, pm in zip(golds, ver[base], ver[m]))
        c = sum(g != pb and g == pm for g, pb, pm in zip(golds, ver[base], ver[m]))
        lo, hi = bootstrap_diff(golds, ver[base], ver[m])
        d = f1_macro(golds, ver[m]) - f1_macro(golds, ver[base])
        lines.append("| %s | %d | %d | %.3f | %+.2f [%+.2f, %+.2f] |" % (m, b, c, mcnemar_exact(b, c), d, lo, hi))
    lines += ["", "A p-value above 0.05 means the difference could be chance. The comparison uses the verdict only.", ""]

    lines += ["## 3. Technique on the true positives (n = %d)" % len(tp_idx), "",
              "| Mode | Exact technique | Same family | Answered NONE | Right in none, wrong here | Wrong in none, right here | McNemar p |",
              "|---|---|---|---|---|---|---|"]
    gold_t = {k: norm_tech(alerts[ids[k]].get("mitre_technique")) for k in tp_idx}
    ans_t = {m: {k: norm_tech(preds[m][ids[k]].get("technique")) for k in tp_idx} for m in modes}
    for m in modes:
        ex = sum(ans_t[m][k] == gold_t[k] for k in tp_idx)
        fam = sum(ans_t[m][k].split(".")[0] == gold_t[k].split(".")[0] for k in tp_idx)
        none_n = sum(ans_t[m][k] == "NONE" for k in tp_idx)
        if m == base:
            lines.append("| %s | %s | %s | %d | | | |" % (m, fmt_ci(ex, len(tp_idx)), fmt_ci(fam, len(tp_idx)), none_n))
            continue
        b = sum(ans_t[base][k] == gold_t[k] and ans_t[m][k] != gold_t[k] for k in tp_idx)
        c = sum(ans_t[base][k] != gold_t[k] and ans_t[m][k] == gold_t[k] for k in tp_idx)
        lines.append("| %s | %s | %s | %d | %d | %d | %.3f |" % (
            m, fmt_ci(ex, len(tp_idx)), fmt_ci(fam, len(tp_idx)), none_n, b, c, mcnemar_exact(b, c)))
    lines.append("")

    if contexts:
        lines += ["## 4. Did the context contain the right technique, and did the model use it? (true positives)", "",
                  "| Mode | Context has the exact technique | Context has the family | Technique right when it was there | Technique right when it was not | Wrong technique copied from the context |",
                  "|---|---|---|---|---|---|"]
        for m in modes:
            if m == "none":
                continue
            ctx = {k: contexts.get((ids[k], m), "") for k in tp_idx}

            def hit(k, exact):
                cands = {gold_t[k]} | aliases.get(gold_t[k], set())
                return any(in_text(c, ctx[k], exact) for c in cands)
            there = [k for k in tp_idx if hit(k, True)]
            absent = [k for k in tp_idx if not hit(k, True)]
            fam = sum(hit(k, False) for k in tp_idx)
            right_there = sum(ans_t[m][k] == gold_t[k] for k in there)
            right_absent = sum(ans_t[m][k] == gold_t[k] for k in absent)
            copied = sum(ans_t[m][k] not in ("", "NONE") and ans_t[m][k] != gold_t[k] and in_text(ans_t[m][k], ctx[k], True) for k in tp_idx)
            lines.append("| %s | %d/%d | %d/%d | %s | %s | %d/%d |" % (
                m, len(there), len(tp_idx), fam, len(tp_idx),
                ("%d/%d" % (right_there, len(there))) if there else "-",
                ("%d/%d" % (right_absent, len(absent))) if absent else "-", copied, len(tp_idx)))
        lines += ["", "If the technique is right as often when the context lacks it as when it has it, the model is not using the context.", ""]

    lines += ["## 5. How the verdicts moved compared with mode %s" % base, "",
              "| Mode | Changed verdict | Became correct | Became wrong |", "|---|---|---|---|"]
    for m in modes:
        if m == base:
            continue
        changed = sum(pb != pm for pb, pm in zip(ver[base], ver[m]))
        better = sum(g != pb and g == pm for g, pb, pm in zip(golds, ver[base], ver[m]))
        worse = sum(g == pb and g != pm for g, pb, pm in zip(golds, ver[base], ver[m]))
        lines.append("| %s | %d | %d | %d |" % (m, changed, better, worse))
    lines.append("")

    out = Path(args.dir)
    (out / ("e3_report_%s.md" % args.split)).write_text("\n".join(lines) + "\n", encoding="utf-8")
    with open(out / ("e3_overall_%s.csv" % args.split), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("\n".join(lines))
    print("written:", out / ("e3_report_%s.md" % args.split))


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", required=True, choices=("val", "test", "train"))
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--dir", default=str(ROOT / "results/e3"))
    ap.add_argument("--dataset", default=str(ROOT / "data/eval/soc_alerts_labeled.jsonl"))
    ap.add_argument("--contexts", default=str(ROOT / "data/eval/contexts.jsonl"))
    ap.add_argument("--aliases", default=str(ROOT / "data/processed/vector/technique_aliases.json"))
    return ap.parse_args(argv)


if __name__ == "__main__":
    analyse(parse_args())
"""Diagnostic for experiment E3: does the model use the context when the right technique IS in it?

Takes the vector contexts of data/eval/contexts.jsonl. For every true positive, the item of the
gold technique is put first (the other items follow, without a duplicate). Alerts that are not true
positives keep their normal vector context, so the mere presence of a context says nothing
about the verdict.

The rows are written with mode "vector" so that run_e3.py accepts them. Use a separate output
folder and never mix these results with the real vector results.

    python scripts/eval/make_oracle_contexts.py
    python scripts/eval/run_e3.py --split val --modes vector --contexts data/eval/contexts_oracle.jsonl --out results/e3_oracle
"""
import argparse
import json
import re
from pathlib import Path


def clean(text):
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)\s]*\)", r"\1", text)
    text = re.sub(r"\s*\(Citation:[^)]*\)", "", text)
    return re.sub(r"\s+", " ", text).strip()


def read_jsonl(path):
    with open(path, encoding="utf-8-sig") as f:
        return [json.loads(line) for line in f if line.strip()]


def oracle_context(gold, vector_context, technique_text, keep=5, max_chars=450):
    first = "(technique %s) %s" % (gold, technique_text[:max_chars])
    rest = []
    for line in (vector_context or "").split("\n"):
        if not re.match(r"^\[\d+\]\s", line):
            continue
        body = re.sub(r"^\[\d+\]\s", "", line)
        if body.startswith("(technique %s)" % gold):
            continue
        rest.append(body)
    items = [first] + rest[:keep - 1]
    return "\n".join("[%d] %s" % (i, body) for i, body in enumerate(items, start=1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="data/eval/soc_alerts_labeled.jsonl")
    ap.add_argument("--contexts", default="data/eval/contexts.jsonl")
    ap.add_argument("--chunks", default="data/processed/vector/chunks.jsonl")
    ap.add_argument("--out", default="data/eval/contexts_oracle.jsonl")
    args = ap.parse_args()

    technique_text = {c["id"]: clean(c["text"]) for c in read_jsonl(args.chunks) if c.get("type") == "technique"}
    alerts = {a["id"]: a for a in read_jsonl(args.dataset)}
    vector = {r["alert_id"]: r for r in read_jsonl(args.contexts) if r["mode"] == "vector"}

    changed = skipped = 0
    rows = []
    for alert_id, alert in alerts.items():
        row = dict(vector[alert_id])
        gold = alert.get("mitre_technique")
        if alert.get("verdict") == "true_positive" and gold in technique_text:
            row["context"] = oracle_context(gold, row.get("context", ""), technique_text[gold])
            row["sources"] = [{"id": gold, "type": "technique", "score": 1.0}]
            changed += 1
        elif alert.get("verdict") == "true_positive":
            skipped += 1
        row["mode"] = "vector"
        rows.append(row)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            print(json.dumps(row, ensure_ascii=False), file=f)
    print("rows: %d | true positives given the gold technique: %d | true positives whose technique is not in the index: %d"
          % (len(rows), changed, skipped))
    print("written:", out)


if __name__ == "__main__":
    main()
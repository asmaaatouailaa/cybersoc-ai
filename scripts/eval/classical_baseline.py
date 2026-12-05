"""Is the dataset learnable, and does it still contain shortcuts?   python scripts/eval/classical_baseline.py

Trains tiny classical models on the train split and scores them on val and test (verdict, 3 classes).
  majority         always the most common verdict: the number any language model must beat
  text (raw_log)   TF-IDF on the log text: what a model can learn from the content
  structure only   only event id + the NAMES of the fields (no values): if this is high, a format shortcut remains
  metadata only    host/user/ip/timestamp-derived features: must be close to the majority baseline
"""
import json, re, sys
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score

DS = Path("data/eval/soc_alerts_labeled.jsonl")
rows = [json.loads(l) for l in open(DS, encoding="utf-8")]
by = {s: [r for r in rows if r["split"] == s] for s in ("train", "val", "test")}
y = {s: [r["verdict"] for r in by[s]] for s in by}


def structure(r):
    keys = re.findall(r"(?:^| )([A-Z][A-Za-z0-9]*)=", r["raw_log"])
    return " ".join(keys)


def meta(r):
    return f"host_{r['host']} user_{r['user'].split(chr(92))[-1]} ip_{r['ip'] != 'NONE'} day_{r['timestamp'][8:10]} hour_{r['timestamp'][11:13]}"


def run(name, feat, **kw):
    vec = TfidfVectorizer(**kw)
    Xtr = vec.fit_transform([feat(r) for r in by["train"]])
    clf = LogisticRegression(max_iter=2000, class_weight="balanced").fit(Xtr, y["train"])
    out = []
    for s in ("val", "test"):
        p = clf.predict(vec.transform([feat(r) for r in by[s]]))
        out.append((accuracy_score(y[s], p), f1_score(y[s], p, average="macro")))
    print(f"{name:18} val acc {out[0][0]:.2f} macroF1 {out[0][1]:.2f} | test acc {out[1][0]:.2f} macroF1 {out[1][1]:.2f}")
    return clf, vec


print("rows per split:", {s: dict(Counter(y[s])) for s in y})
maj = Counter(y["train"]).most_common(1)[0][0]
for s in ("val", "test"):
    print(f"majority ({maj}) on {s}: acc {np.mean([v == maj for v in y[s]]):.2f}")
clf, vec = run("text (raw_log)", lambda r: r["raw_log"], ngram_range=(1, 2), min_df=2, token_pattern=r"[A-Za-z0-9_.$-]{2,}")
run("structure only", structure, token_pattern=r"\S+", ngram_range=(1, 1))
run("metadata only", meta, token_pattern=r"\S+")
names = np.array(vec.get_feature_names_out())
for i, c in enumerate(clf.classes_):
    print(f"top words for {c}:", list(names[np.argsort(-clf.coef_[i])[:12]]))
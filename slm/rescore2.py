"""Re-analyse les resultats deja enregistres, sans relancer les modeles.
Usage : python rescore2.py soc_alerts_labeled.jsonl [tag]
Prend le dernier lancement de 60 alertes ou plus de chaque modele sur le split val.
"""
import csv
import json
import sys
from collections import Counter
from pathlib import Path

from eval_harness_v4 import norm, parse_answer, score

TAG = sys.argv[2] if len(sys.argv) > 2 else ""
with open(sys.argv[1], encoding="utf-8-sig") as f:
    data = {r["id"]: r for r in map(json.loads, filter(str.strip, f))}

latest = {}
for path in sorted(Path("results/01_slm_benchmark").glob("*/config.json"),
                   key=lambda p: p.stat().st_mtime):
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if (cfg.get("split") == "val" and cfg.get("tag", "") == TAG and cfg.get("n_alerts", 0) >= 60 and cfg.get("guide")
            and (path.parent / "summary.csv").exists()):
        latest[cfg["model"]] = path.parent


def show(name, golds, preds):
    s = score(golds, preds, None)
    print(f"  {name} (n={len(golds)}) : accuracy={s['accuracy']:.3f} f1={s['f1']:.3f} "
          f"technique={s['technique_exact_acc']:.3f}")


for model, folder in latest.items():
    with open(folder / "predictions.csv", newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["run"] == "1"]
    golds = [data[r["id"]] for r in rows]
    preds = [parse_answer(r["text"]) for r in rows]
    print(f"\n{model}")
    print("  verdicts predits :", dict(Counter(norm(p["verdict"]) if p else "invalide" for p in preds)))
    pos = [(g, p) for g, p in zip(golds, preds) if g["verdict"] == "true_positive"]
    hits = sum(bool(p) and str(p.get("mitre_technique")).strip().upper() == g["mitre_technique"]
               for g, p in pos)
    print(f"  techniques correctes sur les attaques : {hits}/{len(pos)}")
    show("toute la validation", golds, preds)
    keep = [(g, p) for g, p in zip(golds, preds) if norm(g.get("label_confidence")) != "low"]
    show("sans label_confidence=low", [g for g, _ in keep], [p for _, p in keep])

if latest:
    for verdict in ("true_positive", "benign"):
        fake = {"verdict": verdict, "mitre_technique": "NONE"}
        print(f"\nReference : repondre toujours {verdict}")
        show("toute la validation", golds, [fake] * len(golds))
        show("sans label_confidence=low", [g for g, _ in keep], [fake] * len(keep))
else:
    print("Aucun lancement complet trouve.")

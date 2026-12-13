"""Controle des jeux de fine-tuning sft/train_sft.jsonl et sft/val_sft.jsonl.
Usage : python check_sft.py <dossier_sft> <guide_prompt.txt>
Verifie : nombre d'exemples, repartition des verdicts, et si le guide ACTUEL est bien celui qui est dans les prompts.
"""
import json
import sys
from collections import Counter
from pathlib import Path

sft, guide_path = Path(sys.argv[1]), Path(sys.argv[2])
guide = guide_path.read_text(encoding="utf-8")
for name in ("train_sft.jsonl", "val_sft.jsonl"):
    rows = [json.loads(line) for line in open(sft / name, encoding="utf-8") if line.strip()]
    verdicts = Counter(json.loads(r["messages"][1]["content"])["verdict"] for r in rows)
    same_guide = sum(guide in r["messages"][0]["content"] for r in rows)
    actions_ok = sum("no_action" in r["messages"][0]["content"] for r in rows)
    print(f"{name} : {len(rows)} exemples, {len(set(r['id'] for r in rows))} id distincts, verdicts {dict(verdicts)}")
    print(f"  guide actuel present dans {same_guide}/{len(rows)} prompts ; liste d'actions presente dans {actions_ok}/{len(rows)}")
if same_guide != len(rows):
    print("ATTENTION : ces fichiers ont ete generes avec un AUTRE guide que celui-ci : a regenerer.")
else:
    print("OK : les fichiers correspondent au guide actuel.")

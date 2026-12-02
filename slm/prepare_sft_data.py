"""Prepare les donnees de fine-tuning (train + val seulement, JAMAIS le test).
Usage : python prepare_sft_data.py soc_alerts_labeled.jsonl --guide guide_prompt.txt --actions "block_ip,..."
Sorties : sft/train_sft.jsonl et sft/val_sft.jsonl (format messages user/assistant).
Evaluer ensuite le modele fine-tune avec le MEME prompt : guide, sans exemples ni --reasoning.
"""
import argparse
import json
from pathlib import Path

from eval_harness_v5 import PROMPT, SEVERITIES, VERDICTS, norm, visible_alert


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--guide", required=True)
    ap.add_argument("--actions", required=True)
    ap.add_argument("--exclude-low", action="store_true", help="retire label_confidence=low du train")
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--out-dir", default="sft")
    args = ap.parse_args()

    with open(args.dataset, encoding="utf-8-sig") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    actions = [a.strip() for a in args.actions.split(",")]
    guide = Path(args.guide).read_text(encoding="utf-8")
    out = Path(args.out_dir)
    out.mkdir(exist_ok=True)
    for split, name in (("train", "train_sft.jsonl"), ("val", "val_sft.jsonl")):
        keep = [r for r in rows if r.get("split") == split
                and not (args.exclude_low and split == "train" and norm(r.get("label_confidence")) == "low")]
        if not keep:
            raise SystemExit(f"Aucune alerte pour le split {split}")
        with open(out / name, "w", encoding="utf-8") as f:
            for r in keep:
                prompt = PROMPT.format(guide=guide, examples="", evidence_key="", verdicts=list(VERDICTS),
                                       severities=list(SEVERITIES), actions=actions,
                                       alert=json.dumps(visible_alert(r, args.max_chars), ensure_ascii=False))
                answer = {k: r[k] for k in ("verdict", "severity", "mitre_technique", "recommended_action")}
                f.write(json.dumps({"id": r["id"], "messages": [
                    {"role": "user", "content": prompt},
                    {"role": "assistant", "content": json.dumps(answer, ensure_ascii=False)}]},
                    ensure_ascii=False) + "\n")
        print(f"{name} : {len(keep)} exemples")
    print("Le split test n'est PAS exporte. Rappel : severity et recommended_action sont provisoires.")


if __name__ == "__main__":
    main()

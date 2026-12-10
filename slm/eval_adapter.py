"""Evalue un modele HF (avec ou sans adaptateur QLoRA) sur un split, dans le MEME format de resultats
que eval_harness_v5.py, pour que make_table.py les compare. A lancer dans Colab (GPU).
Exemples :
  python eval_adapter.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --adapter /content/drive/MyDrive/cybersoc/adapter --guide guide_prompt.txt --actions "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action" --tag ft_val
  (sans --adapter : le modele de base dans les memes conditions, pour une comparaison equitable)
Prompt : celui de l'entrainement (guide, sans exemples, sans indices). La vitesse mesuree est celle de Colab.
"""
import argparse
import csv
import json
import time
from datetime import datetime
from pathlib import Path

import torch
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

from eval_harness_v5 import PROMPT, SEVERITIES, VERDICTS, visible_alert


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--split", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--adapter")
    ap.add_argument("--guide", required=True)
    ap.add_argument("--actions", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--max-new-tokens", type=int, default=120)
    ap.add_argument("--out", default="results/01_slm_benchmark")
    args = ap.parse_args()

    with open(args.dataset, encoding="utf-8-sig") as f:
        alerts = [r for r in map(json.loads, filter(str.strip, f)) if r.get("split") == args.split]
    total = len(alerts)
    alerts = alerts[:args.limit]
    actions = [a.strip() for a in args.actions.split(",")]
    guide = Path(args.guide).read_text(encoding="utf-8")

    tok = AutoTokenizer.from_pretrained(args.base)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(
        args.base, torch_dtype=torch.float16, device_map={"": 0},
        quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                               bnb_4bit_compute_dtype=torch.float16, bnb_4bit_use_double_quant=True))
    if args.adapter:
        model = PeftModel.from_pretrained(model, args.adapter)
    model.eval()

    name = args.base + ("+adapter" if args.adapter else "")
    out = Path(args.out) / f"{name.replace('/', '_').replace(':', '_')}_{args.tag}_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True)
    (out / "config.json").write_text(json.dumps(
        {**vars(args), "model": name, "n_alerts": len(alerts), "n_split": total,
         "note": "4-bit nf4, decodage glouton, prompt sans exemples"}, indent=2), encoding="utf-8")

    rows = []
    torch.cuda.reset_peak_memory_stats()
    for i, alert in enumerate(alerts, 1):
        prompt = PROMPT.format(guide=guide, examples="", evidence_key="", verdicts=list(VERDICTS),
                               severities=list(SEVERITIES), actions=actions,
                               alert=json.dumps(visible_alert(alert, args.max_chars), ensure_ascii=False))
        text = tok.apply_chat_template([{"role": "user", "content": prompt}], tokenize=False,
                                       add_generation_prompt=True)
        enc = tok(text, return_tensors="pt", add_special_tokens=False).to("cuda")
        t0 = time.perf_counter()
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=args.max_new_tokens, do_sample=False,
                                 pad_token_id=tok.pad_token_id)
        dt = time.perf_counter() - t0
        new = gen[0][enc["input_ids"].shape[1]:]
        rows.append({"run": 1, "id": alert["id"], "valid": "", "text": tok.decode(new, skip_special_tokens=True),
                     "ttft_s": "", "tokens_per_s": round(len(new) / dt, 3),
                     "memory_mb": round(torch.cuda.max_memory_allocated() / 1024**2, 1)})
        print(f"{i}/{len(alerts)}", end="\r", flush=True)
    with open(out / "predictions.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"\nResultats dans : {out}\nEnsuite : python make_table.py ... --splits {args.split} --tags {args.tag}")


if __name__ == "__main__":
    main()

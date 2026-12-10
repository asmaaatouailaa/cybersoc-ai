"""Benchmark d'inference (semaine 3, taches 11-12-14) : quantification FP16/INT8/INT4, KV cache on/off, batching.
A lancer dans Colab (GPU T4). Meme prompt que eval_adapter.py (guide sans exemples), decodage glouton.

Exemples :
  python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --quant fp16 --cache on  --batch 1 --tag fp16_c1_b1
  python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --quant int4 --cache off --batch 1 --tag int4_nocache --limit 20
  python bench_infer.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --adapter /content/drive/MyDrive/cybersoc/adapter --quant int8 --batch 4 --tag ft_int8_b4

Sorties dans results/02_inference/<modele>_<tag>_<date>/ :
  config.json, predictions.csv (meme format que eval_adapter -> make_table.py), runs.csv (1 ligne par run), summary.csv (moyenne et mediane)
Le TTFT est mesure par un appel generate(max_new_tokens=1) sur le meme lot (temps de pre-remplissage + 1er token).
"""
import argparse
import csv
import json
import statistics
import time
from datetime import datetime
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

from eval_harness_v5 import PROMPT, SEVERITIES, VERDICTS, visible_alert

ACTIONS = "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action"


def load_model(base, quant, adapter):
    kw = {"device_map": {"": 0}}
    if quant == "fp16":
        kw["torch_dtype"] = torch.float16
    elif quant == "int8":
        kw["quantization_config"] = BitsAndBytesConfig(load_in_8bit=True)
        kw["torch_dtype"] = torch.float16
    elif quant == "int4":
        kw["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.float16, bnb_4bit_use_double_quant=True)
        kw["torch_dtype"] = torch.float16
    else:
        raise SystemExit("--quant doit etre fp16, int8 ou int4")
    # SDPA : FlashAttention 2 n'est pas supporte sur T4 (architecture Turing)
    model = AutoModelForCausalLM.from_pretrained(base, attn_implementation="sdpa", **kw)
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter)
    return model.eval()


def timed_generate(model, tok, enc, max_new, use_cache):
    torch.cuda.synchronize()
    t0 = time.perf_counter()
    with torch.no_grad():
        out = model.generate(**enc, max_new_tokens=max_new, do_sample=False,
                             use_cache=use_cache, pad_token_id=tok.pad_token_id)
    torch.cuda.synchronize()
    return out, time.perf_counter() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--split", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--adapter")
    ap.add_argument("--guide", default="guide_prompt.txt")
    ap.add_argument("--quant", default="fp16", choices=["fp16", "int8", "int4"])
    ap.add_argument("--cache", default="on", choices=["on", "off"])
    ap.add_argument("--batch", type=int, default=1)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--max-new-tokens", type=int, default=120)
    ap.add_argument("--out", default="results/02_inference")
    args = ap.parse_args()

    with open(args.dataset, encoding="utf-8-sig") as f:
        alerts = [r for r in map(json.loads, filter(str.strip, f)) if r.get("split") == args.split]
    total = len(alerts)
    alerts = alerts[:args.limit]
    guide = Path(args.guide).read_text(encoding="utf-8")
    actions = [a.strip() for a in ACTIONS.split(",")]
    use_cache = args.cache == "on"

    tok = AutoTokenizer.from_pretrained(args.base)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.padding_side = "left"  # indispensable pour generer par lots
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats()
    model = load_model(args.base, args.quant, args.adapter)
    footprint_mb = round(model.get_memory_footprint() / 1024**2, 1)

    texts = []
    for a in alerts:
        prompt = PROMPT.format(guide=guide, examples="", evidence_key="", verdicts=list(VERDICTS),
                               severities=list(SEVERITIES), actions=actions,
                               alert=json.dumps(visible_alert(a, args.max_chars), ensure_ascii=False))
        texts.append(tok.apply_chat_template([{"role": "user", "content": prompt}], tokenize=False,
                                             add_generation_prompt=True))
    batches = [list(range(i, min(i + args.batch, len(alerts)))) for i in range(0, len(alerts), args.batch)]

    name = args.base + ("+adapter" if args.adapter else "") + f"_{args.quant}"
    out = Path(args.out) / f"{name.replace('/', '_')}_{args.tag}_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True)
    (out / "config.json").write_text(json.dumps(
        {**vars(args), "model": name, "n_alerts": len(alerts), "n_split": total, "attention": "sdpa",
         "footprint_mb": footprint_mb, "gpu": torch.cuda.get_device_name(0)}, indent=2), encoding="utf-8")

    # Echauffement (non mesure) : evite de compter la compilation des noyaux CUDA
    enc = tok(texts[:1], return_tensors="pt", padding=True, add_special_tokens=False).to("cuda")
    timed_generate(model, tok, enc, 8, use_cache)

    pred_rows, run_rows = [], []
    for run in range(1, args.runs + 1):
        torch.cuda.reset_peak_memory_stats()
        t_ttft, t_total, n_tokens = [], 0.0, 0
        for b in batches:
            enc = tok([texts[i] for i in b], return_tensors="pt", padding=True,
                      add_special_tokens=False).to("cuda")
            _, ttft = timed_generate(model, tok, enc, 1, use_cache)
            gen, dt = timed_generate(model, tok, enc, args.max_new_tokens, use_cache)
            new = gen[:, enc["input_ids"].shape[1]:]
            counts = (new != tok.pad_token_id).sum(dim=1).tolist()
            t_ttft.append(ttft)
            t_total += dt
            n_tokens += sum(counts)
            if run == 1:
                for j, i in enumerate(b):
                    pred_rows.append({
                        "run": 1, "id": alerts[i]["id"], "valid": "",
                        "text": tok.decode(new[j], skip_special_tokens=True),
                        "ttft_s": round(ttft, 4), "tokens_per_s": round(counts[j] / dt, 3),
                        "memory_mb": round(torch.cuda.max_memory_allocated() / 1024**2, 1)})
            print(f"run {run}/{args.runs} lot {len(t_ttft)}/{len(batches)}", end="\r", flush=True)
        run_rows.append({"run": run, "batch": args.batch, "quant": args.quant, "cache": args.cache,
                         "ttft_s": round(statistics.mean(t_ttft), 4),
                         "tokens_per_s_total": round(n_tokens / t_total, 3),
                         "peak_memory_mb": round(torch.cuda.max_memory_allocated() / 1024**2, 1),
                         "footprint_mb": footprint_mb})

    for fname, rows in (("predictions.csv", pred_rows), ("runs.csv", run_rows)):
        with open(out / fname, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    summ = []
    for k in ("ttft_s", "tokens_per_s_total", "peak_memory_mb"):
        v = [r[k] for r in run_rows]
        summ.append({"metric": k, "mean": round(statistics.mean(v), 3), "median": round(statistics.median(v), 3),
                     "min": min(v), "max": max(v), "runs": len(v)})
    with open(out / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0]))
        w.writeheader()
        w.writerows(summ)

    print(f"\n{name} | cache={args.cache} | batch={args.batch} | {args.runs} runs | {len(alerts)} alertes")
    for s in summ:
        print(f"  {s['metric']}: moyenne {s['mean']} | mediane {s['median']}")
    print(f"Resultats : {out}")


if __name__ == "__main__":
    main()

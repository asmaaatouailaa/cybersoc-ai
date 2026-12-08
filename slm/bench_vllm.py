"""Benchmark vLLM sur T4 (tache 13) : debit avec batching continu, compare a Transformers (bench_infer.py).
Modele de base uniquement (pas d'adaptateur), FP16, memes alertes et meme prompt que bench_infer.py.

Installation (Colab, de preference dans un runtime neuf) :
  pip install -q vllm
Si l'installation change la version de torch, redemarre le runtime puis relance ce script.

Exemple :
  python bench_vllm.py soc_alerts_labeled.jsonl --split val --base Qwen/Qwen2.5-1.5B-Instruct --limit 24 --runs 3 --tag vllm_fp16

Notes T4 : FlashAttention 2 n'est pas supporte (architecture Turing, capacite 7.5). Si vLLM refuse de demarrer a cause du
backend d'attention, essaie avant de lancer : export VLLM_ATTENTION_BACKEND=XFORMERS (ou TRITON_ATTN selon la version).
Sorties : results/03_vllm/<tag>_<date>/{config.json, summary.csv, runs.csv, predictions.csv}
"""
import argparse
import csv
import json
import statistics
import time
from datetime import datetime
from pathlib import Path

from transformers import AutoTokenizer
from vllm import LLM, SamplingParams

from eval_harness_v5 import PROMPT, SEVERITIES, VERDICTS, visible_alert

ACTIONS = "block_ip,isolate_host,disable_user,reset_password_ticket,quarantine_file,create_ticket,no_action"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset")
    ap.add_argument("--split", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--guide", default="guide_prompt.txt")
    ap.add_argument("--limit", type=int, default=24)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--single", type=int, default=6, help="nombre de requetes envoyees une par une (latence)")
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--max-new-tokens", type=int, default=120)
    ap.add_argument("--gpu-util", type=float, default=0.85)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--out", default="results/03_vllm")
    args = ap.parse_args()

    with open(args.dataset, encoding="utf-8-sig") as f:
        alerts = [r for r in map(json.loads, filter(str.strip, f)) if r.get("split") == args.split][:args.limit]
    guide = Path(args.guide).read_text(encoding="utf-8")
    actions = [a.strip() for a in ACTIONS.split(",")]
    tok = AutoTokenizer.from_pretrained(args.base)
    prompts = []
    for a in alerts:
        p = PROMPT.format(guide=guide, examples="", evidence_key="", verdicts=list(VERDICTS),
                          severities=list(SEVERITIES), actions=actions,
                          alert=json.dumps(visible_alert(a, args.max_chars), ensure_ascii=False))
        prompts.append(tok.apply_chat_template([{"role": "user", "content": p}], tokenize=False,
                                               add_generation_prompt=True))

    llm = LLM(model=args.base, dtype="half", max_model_len=4096, gpu_memory_utilization=args.gpu_util,
              enable_prefix_caching=False)
    sp = SamplingParams(temperature=0.0, max_tokens=args.max_new_tokens)
    llm.generate(prompts[:2], sp)  # echauffement, non mesure

    out = Path(args.out) / f"{args.tag}_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True)
    (out / "config.json").write_text(json.dumps({**vars(args), "n_alerts": len(alerts), "engine": "vllm",
                                                 "dtype": "float16"}, indent=2), encoding="utf-8")

    runs, preds = [], []
    for run in range(1, args.runs + 1):
        t0 = time.perf_counter()
        res = llm.generate(prompts, sp)  # toutes les requetes d'un coup : batching continu
        dt = time.perf_counter() - t0
        n_tok = sum(len(r.outputs[0].token_ids) for r in res)
        # latence en requetes isolees (une par une)
        lat = []
        for p in prompts[:args.single]:
            t1 = time.perf_counter()
            r1 = llm.generate([p], sp)
            lat.append((time.perf_counter() - t1, len(r1[0].outputs[0].token_ids)))
        runs.append({"run": run, "n_alerts": len(alerts), "batch_tokens_per_s": round(n_tok / dt, 3),
                     "batch_total_s": round(dt, 3),
                     "single_latency_s": round(statistics.mean(x[0] for x in lat), 3),
                     "single_tokens_per_s": round(sum(x[1] for x in lat) / sum(x[0] for x in lat), 3)})
        if run == 1:
            preds = [{"id": a["id"], "text": r.outputs[0].text} for a, r in zip(alerts, res)]
        print(f"run {run}/{args.runs} : {runs[-1]['batch_tokens_per_s']} tokens/s (lot), "
              f"{runs[-1]['single_tokens_per_s']} tokens/s (requete isolee)")

    for fname, rows in (("runs.csv", runs), ("predictions.csv", preds)):
        with open(out / fname, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    summ = []
    for k in ("batch_tokens_per_s", "single_latency_s", "single_tokens_per_s"):
        v = [r[k] for r in runs]
        summ.append({"metric": k, "mean": round(statistics.mean(v), 3), "median": round(statistics.median(v), 3),
                     "min": min(v), "max": max(v), "runs": len(v)})
    with open(out / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0]))
        w.writeheader()
        w.writerows(summ)
    print(f"\nvLLM | {args.base} | {len(alerts)} alertes | {args.runs} runs")
    for s in summ:
        print(f"  {s['metric']}: moyenne {s['mean']} | mediane {s['median']}")
    print(f"Resultats : {out}")


if __name__ == "__main__":
    main()

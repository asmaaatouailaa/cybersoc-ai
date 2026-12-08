"""Graphiques de la semaine 3 a partir de results/02_inference/*/ (runs.csv + config.json).
Usage : python make_plots.py [--results results/02_inference] [--out results/02_inference/plots]
Produit : quant_latence.png, quant_debit.png, quant_memoire.png, cache_batch.png (+ inference_summary.csv)
"""
import argparse
import csv
import json
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def collect(root):
    rows = []
    for d in sorted(Path(root).glob("*/")):
        if not (d / "runs.csv").exists():
            continue
        cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
        runs = list(csv.DictReader(open(d / "runs.csv", encoding="utf-8")))
        med = lambda k: statistics.median(float(r[k]) for r in runs)
        mean = lambda k: statistics.mean(float(r[k]) for r in runs)
        rows.append({"tag": cfg["tag"], "model": cfg["model"], "quant": cfg["quant"], "cache": cfg["cache"],
                     "batch": cfg["batch"], "runs": len(runs),
                     "ttft_mean": mean("ttft_s"), "ttft_median": med("ttft_s"),
                     "tps_mean": mean("tokens_per_s_total"), "tps_median": med("tokens_per_s_total"),
                     "peak_mb": med("peak_memory_mb"), "footprint_mb": float(runs[0]["footprint_mb"])})
    return rows


def bar(rows, key, title, ylabel, fname, out):
    labels = [r["tag"] for r in rows]
    plt.figure(figsize=(max(5, 1.2 * len(rows)), 4))
    plt.bar(labels, [r[key] for r in rows], color="#3b6ea5")
    plt.title(title)
    plt.ylabel(ylabel)
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig(out / fname, dpi=150)
    plt.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results/02_inference")
    ap.add_argument("--out", default="results/02_inference/plots")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = collect(args.results)
    if not rows:
        raise SystemExit("aucun resultat trouve")

    with open(out / "inference_summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    quant = [r for r in rows if r["cache"] == "on" and r["batch"] == 1]
    if quant:
        bar(quant, "ttft_median", "Quantification : TTFT (mediane)", "secondes", "quant_latence.png", out)
        bar(quant, "tps_median", "Quantification : debit (mediane)", "tokens/s", "quant_debit.png", out)
        bar(quant, "peak_mb", "Quantification : memoire GPU pic", "Mo", "quant_memoire.png", out)

    cb = [r for r in rows if r["quant"] == "fp16" or True]
    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    for cache, style in (("on", "-o"), ("off", "--s")):
        pts = sorted((r["batch"], r["tps_median"], r["ttft_median"]) for r in cb if r["cache"] == cache)
        if pts:
            ax[0].plot([p[0] for p in pts], [p[1] for p in pts], style, label=f"cache {cache}")
            ax[1].plot([p[0] for p in pts], [p[2] for p in pts], style, label=f"cache {cache}")
    ax[0].set_title("Debit total vs taille de lot")
    ax[0].set_xlabel("batch")
    ax[0].set_ylabel("tokens/s")
    ax[1].set_title("TTFT vs taille de lot")
    ax[1].set_xlabel("batch")
    ax[1].set_ylabel("secondes")
    ax[0].legend()
    plt.tight_layout()
    plt.savefig(out / "cache_batch.png", dpi=150)
    print(f"{len(rows)} experiences -> {out}")


if __name__ == "__main__":
    main()

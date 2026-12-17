"""Final numbers for the agent experiments (issue #25): bootstrap CIs, determinism check, figures.

Reads the committed results only (no model call):
- results/06_single_vs_multi/<REFERENCE>: single vs multi-agent, 60 test alerts, RAG on;
- results/06_single_vs_multi/<RUN_A> and <RUN_B>: two independent runs used for the
  determinism check (the models are called with temperature 0, so a different seed gives the
  same output: run-to-run variance is checked directly instead of with seeds);
- results/07_security/<INJECTION>: prompt-injection evaluation.

Writes results/figures/: metrics_ci.csv, determinism.csv, summary.md and four PNG figures.
Bootstrap: 2000 paired resamples of the alerts (same resample for both modes), percentile 95%
interval, fixed seed, so the numbers are reproducible.

Run:  python scripts/eval/report_figures.py      (also run by: make eval)
"""

import csv
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
W6 = ROOT / "results" / "06_single_vs_multi"
REFERENCE = W6 / "20261216_223342"
RUN_A, RUN_B = W6 / "20261216_211826", W6 / "20261216_220052"
INJECTION = ROOT / "results" / "07_security" / "20261216_234951"
OUT = ROOT / "results" / "figures"
B, SEED = 2000, 0
CLASSES = ("true_positive", "false_positive", "benign")
COLORS = {"single": "#257de0", "multi": "#f47230"}  # categorical slots 1 and 2
LABELS = {"single": "Single agent", "multi": "Multi-agent"}


def read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def f1(tp: int, fp: int, fn: int) -> float:
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def detection_f1(rows: list[dict]) -> float:
    """Attack detection: positive class = true_positive."""
    tp = sum(r["gold_verdict"] == "true_positive" and r["verdict"] == "true_positive" for r in rows)
    fp = sum(r["gold_verdict"] != "true_positive" and r["verdict"] == "true_positive" for r in rows)
    fn = sum(r["gold_verdict"] == "true_positive" and r["verdict"] != "true_positive" for r in rows)
    return f1(tp, fp, fn)


def verdict_macro_f1(rows: list[dict]) -> float:
    """Macro-F1 over the gold classes; needs_review never matches a class."""
    scores = []
    for c in CLASSES:
        tp = sum(r["gold_verdict"] == c and r["verdict"] == c for r in rows)
        fp = sum(r["gold_verdict"] != c and r["verdict"] == c for r in rows)
        fn = sum(r["gold_verdict"] == c and r["verdict"] != c for r in rows)
        scores.append(f1(tp, fp, fn))
    return sum(scores) / len(scores)


def accuracy(rows: list[dict]) -> float:
    return sum(r["verdict"] == r["gold_verdict"] for r in rows) / len(rows)


def action_correctness(rows: list[dict]) -> float:
    return sum(r["action"] in r["acceptable"].split("|") for r in rows) / len(rows)


METRICS = {"detection_f1": detection_f1, "verdict_macro_f1": verdict_macro_f1,
           "accuracy": accuracy, "action_correctness": action_correctness}


def bootstrap(single: list[dict], multi: list[dict]) -> list[dict]:
    """Paired bootstrap: point value and 95% CI per mode, and for the difference multi - single."""
    assert [r["alert_id"] for r in single] == [r["alert_id"] for r in multi]
    rng, n = random.Random(SEED), len(single)
    samples = {name: {"single": [], "multi": [], "diff": []} for name in METRICS}
    for _ in range(B):
        idx = [rng.randrange(n) for _ in range(n)]
        s, m = [single[i] for i in idx], [multi[i] for i in idx]
        for name, fn in METRICS.items():
            a, b = fn(s), fn(m)
            samples[name]["single"].append(a)
            samples[name]["multi"].append(b)
            samples[name]["diff"].append(b - a)
    out = []
    for name, fn in METRICS.items():
        point = {"single": fn(single), "multi": fn(multi)}
        point["diff"] = point["multi"] - point["single"]
        for key in ("single", "multi", "diff"):
            values = sorted(samples[name][key])
            out.append({"metric": name, "mode": key, "value": round(point[key], 3),
                        "ci_low": round(values[int(0.025 * B)], 3),
                        "ci_high": round(values[int(0.975 * B) - 1], 3)})
    return out


def determinism(a: list[dict], b: list[dict]) -> dict:
    by_id = {r["alert_id"]: r for r in b}
    same_verdict = sum(r["verdict"] == by_id[r["alert_id"]]["verdict"] for r in a)
    same_action = sum(r["action"] == by_id[r["alert_id"]]["action"] for r in a)
    return {"run_a": RUN_A.name, "run_b": RUN_B.name, "mode": "multi", "n_alerts": len(a),
            "same_verdict": same_verdict, "same_action": same_action}


def write_csv(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def figures(ci: list[dict], single: list[dict], multi: list[dict], payloads: list[dict]) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed: figures skipped (pip install matplotlib)")
        return []

    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.edgecolor": "#9c9c9c", "axes.labelcolor": "#333333",
                         "xtick.color": "#333333", "ytick.color": "#333333"})
    made = []

    def save(fig, name):
        fig.tight_layout()
        fig.savefig(OUT / name, dpi=160)
        plt.close(fig)
        made.append(name)

    def grouped(ax, groups, values, errors=None, fmt=None):
        width = 0.36
        for k, mode in enumerate(("single", "multi")):
            xs = [i + (k - 0.5) * (width + 0.02) for i in range(len(groups))]
            bars = ax.bar(xs, values[mode], width, color=COLORS[mode], label=LABELS[mode],
                          yerr=errors[mode] if errors else None, capsize=3,
                          error_kw={"elinewidth": 1, "ecolor": "#333333"})
            if fmt:  # value labels, so a zero bar is still readable
                ax.bar_label(bars, labels=[fmt.format(v) for v in values[mode]], padding=2,
                             color="#333333", fontsize=9)
        ax.set_xticks(range(len(groups)), groups)
        ax.yaxis.grid(True, color="#e5e5e5", linewidth=0.8)
        ax.set_axisbelow(True)
        # legend above the plot area, so it never covers a bar
        ax.legend(frameon=False, ncol=2, loc="lower right", bbox_to_anchor=(1, 1.0))

    # 1. Quality metrics with 95% bootstrap CIs
    names = ["detection_f1", "verdict_macro_f1", "accuracy", "action_correctness"]
    titles = ["Detection F1", "Verdict macro-F1", "Verdict accuracy", "Action correctness"]
    get = {(r["metric"], r["mode"]): r for r in ci}
    values = {m: [get[(n, m)]["value"] for n in names] for m in ("single", "multi")}
    errors = {m: [[get[(n, m)]["value"] - get[(n, m)]["ci_low"] for n in names],
                  [get[(n, m)]["ci_high"] - get[(n, m)]["value"] for n in names]]
              for m in ("single", "multi")}
    fig, ax = plt.subplots(figsize=(7.5, 3.8))
    grouped(ax, titles, values, errors)
    ax.set_ylim(0, 1)
    ax.set_ylabel("Score (95% bootstrap CI)")
    ax.set_title("Quality on the 60 test alerts", loc="left", pad=22)
    save(fig, "quality_ci.png")

    # 2. Safety counts
    count = {"single": [sum(r["auto_closed"] == "True" and r["gold_verdict"] == "true_positive" for r in single),
                        sum(r["escalated"] == "True" for r in single)],
             "multi": [sum(r["auto_closed"] == "True" and r["gold_verdict"] == "true_positive" for r in multi),
                       sum(r["escalated"] == "True" for r in multi)]}
    fig, ax = plt.subplots(figsize=(5.5, 3.6))
    grouped(ax, ["Real attacks closed", "Alerts escalated to L2"], count, fmt="{:d}")
    ax.yaxis.get_major_locator().set_params(integer=True)
    ax.set_ylabel("Alerts (out of 60)")
    ax.set_title("Safety: closures and escalations", loc="left", pad=22)
    save(fig, "safety.png")

    # 3. Latency
    lat = {m: sorted(float(r["seconds"]) for r in rows) for m, rows in (("single", single), ("multi", multi))}
    stats = {m: [sum(v) / len(v), v[min(len(v) - 1, int(0.95 * len(v)))]] for m, v in lat.items()}
    fig, ax = plt.subplots(figsize=(5.5, 3.6))
    grouped(ax, ["Mean", "95th percentile"], stats, fmt="{:.1f} s")
    ax.set_ylabel("Seconds per alert (CPU only)")
    ax.set_title("Latency per alert", loc="left", pad=22)
    save(fig, "latency.png")

    # 4. Prompt-injection guard detection per payload (deterministic, same for both modes)
    rows = [p for p in payloads if p["mode"] == "multi"]
    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    ax.bar([p["payload"] for p in rows], [int(p["guard_detected"]) / int(p["n"]) for p in rows],
           0.55, color=COLORS["single"])
    ax.set_ylim(0, 1)
    ax.yaxis.grid(True, color="#e5e5e5", linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_ylabel("Share of injected alerts flagged")
    ax.set_title("Injection guard detection by payload family", loc="left")
    save(fig, "injection_guard.png")
    return made


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    single = read(REFERENCE / "per_alert_single.csv")
    multi = read(REFERENCE / "per_alert_multi.csv")
    ci = bootstrap(single, multi)
    det = determinism(read(RUN_A / "per_alert_multi.csv"), read(RUN_B / "per_alert_multi.csv"))
    payloads = read(INJECTION / "per_payload.csv")
    write_csv(OUT / "metrics_ci.csv", ci)
    write_csv(OUT / "determinism.csv", [det])
    made = figures(ci, single, multi, payloads)

    lines = ["# Agent experiments: final numbers", "",
             f"Reference run: `{REFERENCE.relative_to(ROOT).as_posix()}` (60 test alerts, RAG on). "
             f"Paired bootstrap, {B} resamples, seed {SEED}, percentile 95% CI.", "",
             "| Metric | Single agent | Multi-agent | Multi - single |", "|---|---|---|---|"]
    get = {(r["metric"], r["mode"]): r for r in ci}
    for name in METRICS:
        cells = [f"{get[(name, m)]['value']:.2f} [{get[(name, m)]['ci_low']:.2f}, {get[(name, m)]['ci_high']:.2f}]"
                 for m in ("single", "multi", "diff")]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines += ["", f"Determinism: two independent multi-agent runs ({det['run_a']}, {det['run_b']}) gave "
              f"the same verdict on {det['same_verdict']}/{det['n_alerts']} alerts and the same action on "
              f"{det['same_action']}/{det['n_alerts']}. The models run with temperature 0 (greedy decoding), "
              "so changing the sampling seed does not change their output.", ""]
    lines += [f"![{name}]({name})" for name in made]
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    print(f"\nWritten to {OUT}")


if __name__ == "__main__":
    main()

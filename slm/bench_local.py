"""Benchmark local : 3 modeles x 5 prompts x 3 runs via Ollama.
Usage : python bench_local.py [--runs 3]
Resultats : results/01_slm_benchmark/local_<date>/{runs.csv,summary.csv,env.txt}
"""
import argparse
import csv
import platform
import statistics
import subprocess
from datetime import datetime
from pathlib import Path

from generate import generate

MODELS = ["qwen2.5:1.5b", "qwen2.5:3b", "phi3.5:3.8b-mini-instruct-q4_K_M"]
PROMPTS = {
    "p1_court": "Explain in two sentences what a SOC analyst does.",
    "p2_mitre": "What is MITRE ATT&CK technique T1003.001 and how can it be detected? Answer in 5 lines.",
    "p3_log": "Sysmon EventID=1 Image=C:\\Windows\\System32\\cmd.exe ParentImage=C:\\Program Files\\Microsoft Office\\WINWORD.EXE "
              "CommandLine=cmd.exe /c powershell -enc SQBFAFgA. Is this suspicious? Give verdict, severity and one action.",
    "p4_incident": "A host shows repeated failed SSH logins from one external IP, then one success, then a new cron job. "
                   "Write a short incident summary with three recommended steps.",
    "p5_liste": "List ten common Windows persistence techniques, one short line each.",
}
PARAMS = {"temperature": 0, "seed": 42, "max_tokens": 200}


def sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "indisponible"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()
    out = Path("results/01_slm_benchmark") / f"local_{datetime.now():%Y%m%d_%H%M%S}"
    out.mkdir(parents=True)
    env = [f"date: {datetime.now().isoformat(timespec='seconds')}", f"os: {platform.platform()}",
           f"cpu: {platform.processor()}", f"ollama: {sh('ollama --version')}",
           f"power_scheme: {sh('powercfg /getactivescheme')}",
           f"battery: {sh('WMIC Path Win32_Battery Get BatteryStatus')}",
           f"params: {PARAMS}", "note: preciser a la main secteur/batterie et applications ouvertes"]
    (out / "env.txt").write_text("\n".join(env), encoding="utf-8")

    rows = []
    for model in MODELS:
        print(f"\n{model} : chauffe")
        generate("Reply with OK", model, PARAMS)
        for pid, prompt in PROMPTS.items():
            for run in range(1, args.runs + 1):
                r = generate(prompt, model, PARAMS)
                rows.append({"model": model, "prompt": pid, "run": run, "ttft_s": r["ttft_s"],
                             "tokens_per_s": r["tokens_per_s"], "memory_mb": r["memory_mb"]})
                print(f"  {pid} run {run}", end="\r", flush=True)
        with open(out / "runs.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)

    summary = []
    for model in MODELS:
        mine = [r for r in rows if r["model"] == model]
        line = {"model": model, "n": len(mine)}
        for k in ("ttft_s", "tokens_per_s", "memory_mb"):
            v = [r[k] for r in mine if r[k] is not None]
            line[k + "_mean"] = statistics.mean(v) if v else None
            line[k + "_median"] = statistics.median(v) if v else None
        summary.append(line)
    with open(out / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0]))
        w.writeheader()
        w.writerows(summary)
    print("\n")
    for s in summary:
        print({k: (round(v, 2) if isinstance(v, float) else v) for k, v in s.items()})
    print("Resultats dans :", out)


if __name__ == "__main__":
    main()

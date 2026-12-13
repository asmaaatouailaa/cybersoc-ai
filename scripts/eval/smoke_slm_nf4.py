"""Smoke test of cybersoc-slm-nf4 through the agent stack (W4).

Sends the first N test alerts of data/eval/soc_alerts_labeled.jsonl with the training
prompt and compares the parsed answer with the label.
Run: python -m scripts.eval.smoke_slm_nf4 [N]
"""

import json
import sys
import time

from agents.llm import OllamaLLM
from agents.slm_prompt import ROOT, build_prompt, parse_answer

DATASET = ROOT / "data" / "eval" / "soc_alerts_labeled.jsonl"


def main(n: int = 3) -> None:
    with open(DATASET, encoding="utf-8-sig") as f:
        alerts = [json.loads(line) for line in f if line.strip()]
    test = [a for a in alerts if a.get("split") == "test"][:n]
    llm = OllamaLLM("cybersoc-slm-nf4")
    for alert in test:
        start = time.perf_counter()
        raw = llm.chat("", build_prompt(alert))
        answer = parse_answer(raw)
        gold = [alert.get(k) for k in ("verdict", "severity", "mitre_technique",
                                        "recommended_action")]
        print(f"{alert.get('id')}  ({time.perf_counter() - start:.1f} s)")
        print(f"  gold : {gold}")
        print(f"  model: {answer if answer else 'INVALID -> ' + raw[:200]}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
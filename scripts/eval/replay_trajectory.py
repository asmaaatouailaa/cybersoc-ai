"""Replay the trajectory of one alert from a W6 run (issue #22, LLMOps).

Run: python -m scripts.eval.replay_trajectory results/06_single_vs_multi/<run> CS-0003
Prints, for each mode, the steps taken (node by node for the multi-agent graph).
"""

import json
import sys
from pathlib import Path


def main(run_dir: str, alert_id: str) -> None:
    found = False
    for path in sorted(Path(run_dir).glob("trajectories_*.jsonl")):
        with open(path, encoding="utf-8") as f:
            for line in f:
                record = json.loads(line)
                if record["alert_id"] != alert_id:
                    continue
                found = True
                print(f"=== {record['mode']} - {alert_id} ===")
                for i, step in enumerate(record["steps"], 1):
                    detail = {k: v for k, v in step.items() if k != "node"}
                    print(f"{i}. {step['node']}: {json.dumps(detail, ensure_ascii=False)}")
    if not found:
        print(f"No trajectory for {alert_id} in {run_dir}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python -m scripts.eval.replay_trajectory <run_dir> <alert_id>")
    main(sys.argv[1], sys.argv[2])

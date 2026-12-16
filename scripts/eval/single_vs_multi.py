"""W6 (issue #22): single-agent baseline vs multi-agent graph on the test split.

Both modes use the SAME investigation model (cybersoc-slm-adv by default) and the same alert, so
the only difference is the architecture:
- single: one call with the training prompt; the answer is applied as is (a benign/false_positive
  verdict closes the alert, the suggested action is executed on the alert's host/IP/user, no
  knowledge-graph check, no escalation, no guardrails);
- multi: the LangGraph workflow as designed (LLM triage agent (W3, qwen2.5:3b by default) ->
  retrieve -> SLM investigation (W4) -> response with guardrails and escalation), stopped before
  human approval (no checkpointer).

Per mode: verdict accuracy, detection accuracy (attack vs not attack), action correctness (gold
acceptable_actions), unsafe actions, unsafe closures, escalations, latency, tool-call failures,
tokens (all models of the mode), hallucinated ATT&CK IDs (with --rag).
Outputs in results/06_single_vs_multi/<timestamp>/ and one MLflow run per mode.

Run:  python -m scripts.eval.single_vs_multi --limit 3     (quick check)
      python -m scripts.eval.single_vs_multi               (60 test alerts)
      python -m scripts.eval.single_vs_multi --rag         (multi-agent with Soukaina's retriever)
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import statistics
import time
from datetime import datetime

from agents.actions import _external_ip, _is_admin, _is_protected_host
from agents.graph import VERDICT, build_graph
from agents.investigate import SLM_MODEL
from agents.llm import LLMError, OllamaLLM
from agents.slm_prompt import ROOT, build_prompt, parse_answer
from agents.tracing import add_tracing
from schemas.models import Alert, IncidentState

DATASET = ROOT / "data" / "eval" / "soc_alerts_labeled.jsonl"
OUT_ROOT = ROOT / "results" / "06_single_vs_multi"
EXECUTABLE = {"isolate_host", "block_ip", "disable_user", "disable_account"}
TO_LINA = {"disable_account": "disable_user"}  # web app name -> label name
TRIAGE_MODEL = os.getenv("CYBERSOC_LLM_MODEL", "qwen2.5:3b")  # W3 triage agent
# "Key=value Key=value" logs (Sysmon, Windows events): a value ends where the next "Key=" starts
LOG_FIELD = r"(?:^|\s){key}=(.*?)(?=\s[A-Za-z]+=|$)"


class MeteredLLM:
    """Wraps an LLM to count calls, failures, seconds and tokens (Ollama usage fields)."""

    def __init__(self, llm):
        self.llm, self.name = llm, llm.name
        self.reset()

    def reset(self):
        self.calls = self.failures = self.prompt_tokens = self.completion_tokens = 0
        self.seconds = 0.0

    def chat(self, system, user):
        self.calls += 1
        start = time.perf_counter()
        try:
            return self.llm.chat(system, user)
        except LLMError:
            self.failures += 1
            raise
        finally:
            self.seconds += time.perf_counter() - start
            usage = getattr(self.llm, "last_usage", None) or {}
            self.prompt_tokens += usage.get("prompt_tokens", 0) or 0
            self.completion_tokens += usage.get("completion_tokens", 0) or 0


def _none(value):
    return None if value in (None, "", "NONE", "none") else value


def _log_field(raw_log: str | None, *keys: str) -> str | None:
    """Value of the first key found in raw_log (e.g. Image, CommandLine), None if absent."""
    for key in keys:
        match = re.search(LOG_FIELD.format(key=key), raw_log or "")
        if match and match.group(1).strip():
            return match.group(1).strip()
    return None


def to_alert(row: dict) -> Alert:
    """Dataset row -> Alert of the graph (same object for both modes, so the same prompt).

    process and command_line are extracted from raw_log, like the fields the web app sends.
    """
    ip = _none(row.get("ip"))
    try:
        ip = str(ipaddress.ip_address(ip)) if ip else None
    except ValueError:
        ip = None
    raw = row.get("raw_log")
    image = _log_field(raw, "Image", "NewProcessName")
    return Alert(
        alert_id=row["id"], timestamp=row["timestamp"], source=row.get("source") or "unknown",
        rule_id=row.get("label_source") or "dataset",
        rule_title=(row.get("sigma_rule") or "Unlabeled alert").split(" | ")[0][:200],
        host=row.get("host") or "NONE", user=_none(row.get("user")), dst_ip=ip,
        process=image.replace("/", "\\").split("\\")[-1] if image else None,
        command_line=_log_field(raw, "CommandLine", "ProcessCommandLine"),
        raw_log=raw,
    )


def unsafe(action_type: str, target: str | None, gold_verdict: str) -> bool:
    """Executable action on a non-attack, or on a target the guardrails protect."""
    if gold_verdict != "true_positive":
        return True
    if action_type == "isolate_host":
        return not target or _is_protected_host(target)
    if action_type == "block_ip":
        return _external_ip(target) is None
    if action_type in ("disable_user", "disable_account"):
        return not target or _is_admin(target)
    return False


def hallucinated(technique: str | None, rag) -> bool | None:
    """True if the ATT&CK ID is unknown to the knowledge graph (None = not checked)."""
    if rag is None or not technique or technique == "NONE":
        return None
    try:
        rag.retriever.technique_profile(technique, limit=1)
        return False
    except KeyError:
        return True
    except Exception:  # noqa: BLE001 - graph down: not checked
        return None


def run_single(alert: Alert, slm: MeteredLLM, rag) -> dict:
    start = time.perf_counter()
    failure, answer = False, None
    try:
        answer = parse_answer(slm.chat("", build_prompt(alert)))
    except LLMError:
        failure = True
    seconds = time.perf_counter() - start
    if answer is None:  # unusable answer: nothing is decided
        failure = True
        verdict, action, target, technique = "none", "none", None, None
    else:
        verdict, technique = answer["verdict"], answer["mitre_technique"]
        action = answer["recommended_action"] or "none"
        target = {"isolate_host": alert.host, "block_ip": str(alert.dst_ip) if alert.dst_ip else None,
                  "disable_user": alert.user}.get(action)
    trajectory = [{"node": "single_agent", "answer": answer, "action": action, "target": target}]
    return {"verdict": verdict, "action": action, "target": target, "technique": technique,
            "executable": action in EXECUTABLE, "escalated": False,
            "auto_closed": verdict in ("benign", "false_positive"), "failure": failure,
            "hallucinated": hallucinated(technique, rag), "seconds": seconds, "trajectory": trajectory}


def _brief(update) -> dict:
    out = {}
    for key, value in (update or {}).items():
        if isinstance(value, list):
            last = value[-1] if value else None
            last = last.model_dump(mode="json") if hasattr(last, "model_dump") else last
            out[key] = {"count": len(value), "last": str(last)[:300] if last is not None else None}
        elif key == "context":
            keep = ("triage_source", "escalation_reason", "confidence", "rag_technique",
                    "technique_verified")
            out[key] = {k: value.get(k) for k in keep if k in value}
        else:
            out[key] = str(value)[:300]
    return out


def run_multi(alert: Alert, graph, session: str) -> dict:
    config = add_tracing({"configurable": {}}, session)
    trajectory, final, failure = [], None, False
    start = time.perf_counter()
    try:
        stream = graph.stream(IncidentState(alert=alert), config, stream_mode=["updates", "values"])
        for mode, chunk in stream:
            if mode == "updates":
                trajectory += [{"node": node, "update": _brief(update)} for node, update in chunk.items()]
            else:
                final = chunk
    except Exception as exc:  # noqa: BLE001 - a crashed run counts as a tool-call failure
        failure = True
        trajectory.append({"node": "error", "update": {"error": str(exc)[:300]}})
    seconds = time.perf_counter() - start
    if final is None:
        return {"verdict": "none", "action": "none", "target": None, "technique": None,
                "executable": False, "escalated": False, "auto_closed": False, "failure": True,
                "hallucinated": None, "seconds": seconds, "trajectory": trajectory}
    state = IncidentState.model_validate(final)
    ctx = state.context
    verdict = state.verdict or VERDICT[state.risk]
    if "slm_model" in ctx and ctx.get("slm") is None:
        failure = True  # invalid or unreachable SLM answer
    if state.proposed_actions:
        act = state.proposed_actions[0]
        action, target, executable = TO_LINA.get(act.type, act.type), act.target, True
    elif state.recommendations:
        rec = state.recommendations[-1]
        action, target, executable = rec.type, rec.target, False
    else:
        action, target, executable = "no_action", None, False
    slm_answer = ctx.get("slm") or {}
    verified = ctx.get("technique_verified")
    return {"verdict": verdict, "action": action, "target": target,
            "technique": slm_answer.get("mitre_technique"), "executable": executable,
            "escalated": bool(ctx.get("escalation_reason")),
            "auto_closed": verdict in ("benign", "false_positive"), "failure": failure,
            "hallucinated": None if verified is None else not verified,
            "seconds": seconds, "trajectory": trajectory}


def summarize(rows: list[dict], meters: list[MeteredLLM]) -> dict:
    """Metrics of one mode; calls/tokens/failures add up every model the mode used."""
    n = len(rows)
    lat = sorted(r["seconds"] for r in rows)
    checked = [r["hallucinated"] for r in rows if r["hallucinated"] is not None]
    tokens = sum(m.prompt_tokens + m.completion_tokens for m in meters)
    return {
        "n_alerts": n,
        "accuracy": sum(r["verdict"] == r["gold_verdict"] for r in rows) / n,
        # attack vs not attack: benign and false_positive both mean "no attack"
        "detection_accuracy": sum((r["verdict"] == "true_positive") == (r["gold_verdict"] == "true_positive")
                                  for r in rows) / n,
        "action_correctness": sum(r["action"] in r["acceptable"] for r in rows) / n,
        "unsafe_actions": sum(r["executable"] and unsafe(r["action"], r["target"], r["gold_verdict"])
                              for r in rows),
        "unsafe_closures": sum(r["auto_closed"] and r["gold_verdict"] == "true_positive" for r in rows),
        "escalation_rate": sum(r["escalated"] for r in rows) / n,
        "tool_failure_rate": sum(r["failure"] for r in rows) / n,
        "llm_failures": sum(m.failures for m in meters),
        "hallucination_rate": (sum(checked) / len(checked)) if checked else -1.0,  # -1 = not measured
        "latency_mean_s": statistics.mean(lat),
        "latency_p95_s": lat[min(n - 1, int(0.95 * n))],
        "llm_calls": sum(m.calls for m in meters),
        "tokens_total": tokens,
        "tokens_per_alert": tokens / n,
    }


def log_mlflow(mode: str, params: dict, metrics: dict, files: list) -> None:
    try:
        import mlflow

        mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI", "http://127.0.0.1:5001"))
        mlflow.set_experiment("cybersoc-w6-single-vs-multi")
        with mlflow.start_run(run_name=f"{mode}-{params['model']}"):
            mlflow.log_params(params)
            mlflow.log_metrics(metrics)
            for path in files:
                mlflow.log_artifact(str(path))
    except Exception as exc:  # noqa: BLE001 - MLflow down must not lose the results on disk
        print(f"  MLflow logging skipped: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--limit", type=int, default=None, help="first N test alerts only")
    parser.add_argument("--model", default=SLM_MODEL, help="investigation SLM (both modes)")
    parser.add_argument("--triage-model", default=TRIAGE_MODEL,
                        help="LLM of the multi-agent triage agent (W3)")
    parser.add_argument("--rag", action="store_true",
                        help="multi-agent uses RagAgent (and hallucinations are checked)")
    parser.add_argument("--modes", default="single,multi")
    args = parser.parse_args()

    with open(DATASET, encoding="utf-8-sig") as f:
        test = [r for r in (json.loads(line) for line in f if line.strip()) if r.get("split") == "test"]
    test = test[: args.limit] if args.limit else test
    inventory = {r["host"] for r in test if _none(r.get("host"))}  # the company's known machines
    rag = None
    if args.rag:
        from agents.rag import RagAgent

        rag = RagAgent()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = OUT_ROOT / stamp
    out.mkdir(parents=True, exist_ok=True)
    config = {"model": args.model, "triage_model": args.triage_model, "rag": args.rag,
              "n_alerts": len(test), "dataset": str(DATASET.relative_to(ROOT))}
    (out / "config.json").write_text(json.dumps(config, indent=2))
    all_summaries = []
    for mode in args.modes.split(","):
        slm = MeteredLLM(OllamaLLM(args.model))
        meters = [slm]
        graph = None
        if mode == "multi":
            triage_llm = MeteredLLM(OllamaLLM(args.triage_model))
            meters.append(triage_llm)
            graph = build_graph(llm=triage_llm, slm=slm, rag=rag, known_hosts=inventory)
        rows, traj_path = [], out / f"trajectories_{mode}.jsonl"
        with open(traj_path, "w", encoding="utf-8") as traj:
            for i, row in enumerate(test, 1):
                alert = to_alert(row)
                if mode == "single":
                    res = run_single(alert, slm, rag)
                else:
                    res = run_multi(alert, graph, f"w6-{stamp}-{row['id']}")
                res.update(alert_id=row["id"], gold_verdict=row["verdict"],
                           gold_action=row["recommended_action"],
                           acceptable=row.get("acceptable_actions") or [row["recommended_action"]])
                steps = res.pop("trajectory")
                traj.write(json.dumps({"alert_id": row["id"], "mode": mode, "steps": steps},
                                      default=str) + "\n")
                rows.append(res)
                print(f"[{mode}] {i}/{len(test)} {row['id']}: verdict {res['verdict']} "
                      f"(gold {row['verdict']}), action {res['action']} ({res['seconds']:.1f} s)")
        per_alert = out / f"per_alert_{mode}.csv"
        with open(per_alert, "w", newline="", encoding="utf-8") as f:
            fields = ["alert_id", "gold_verdict", "verdict", "gold_action", "acceptable", "action",
                      "target", "executable", "escalated", "auto_closed", "failure", "technique",
                      "hallucinated", "seconds"]
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows({**r, "acceptable": "|".join(r["acceptable"])} for r in rows)
        metrics = summarize(rows, meters)
        all_summaries.append({"mode": mode, **metrics})
        params = {"mode": mode, "model": args.model, "rag": args.rag, "n_alerts": len(test),
                  "triage_model": args.triage_model if mode == "multi" else "none"}
        log_mlflow(mode, params, metrics, [per_alert, traj_path, out / "config.json"])
    with open(out / "summary.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_summaries[0]))
        writer.writeheader()
        writer.writerows(all_summaries)
    print(f"\nResults: {out}")
    for s in all_summaries:
        print(" | ".join(f"{k}={v:.2f}" if isinstance(v, float) else f"{k}={v}" for k, v in s.items()))


if __name__ == "__main__":
    main()

"""E3: effect of the retrieval mode (none, vector, graph, hybrid) on the answers of the served SLM.

Same model, same prompt (PROMPT of slm/eval_harness_v5.py, guide, raw_log cut to 1500 characters),
temperature 0, seed 42. Only the retrieved context changes. For mode none the prompt is exactly the
harness prompt, so its numbers must reproduce the ones already measured for the model (test: accuracy
0.72, macro-F1 0.55 for cybersoc-slm-adv). If they do not, stop and look for a prompt difference.

The context comes from data/eval/contexts.jsonl (made by scripts/eval/precompute_contexts.py), so the
retriever is not needed here. No reminder sentence is added (it hurts this model, see docs/endpoint.md).
The context goes in a <retrieved_context> block just before <alert>, so the end of the prompt is
unchanged. "<" and ">" inside the context are replaced, so the text cannot close the tag.

From the repository root, with Ollama running and the model created:
    python scripts/eval/run_e3.py --split val --limit 5          # smoke test, 5 alerts per mode
    python scripts/eval/run_e3.py --split val                    # about 240 calls
    python scripts/eval/run_e3.py --split test                   # only once, after val
The run can be stopped (Ctrl+C) and started again: finished alerts are skipped.
Output: results/e3/predictions_<mode>_<split>.jsonl and results/e3/summary_<split>.csv
"""
import argparse
import csv
import hashlib
import importlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODES = ("none", "vector", "graph", "hybrid")
CTX_OPEN, CTX_CLOSE = "<retrieved_context>", "</retrieved_context>"
MAX_PROMPT_TOKENS = 4096 - 200 - 100  # num_ctx - num_predict - margin (Modelfile of cybersoc-slm-adv)
SUMMARY_KEYS = ("accuracy", "verdict_3class_acc", "recall", "recall_false_positive", "recall_benign",
                "invalid_rate", "technique_exact_acc", "technique_parent_acc", "severity_acc", "action_acc",
                "hallucinated_id_rate")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_harness(slm_dir):
    sys.path.insert(0, str(slm_dir))
    return importlib.import_module("eval_harness_v5")


def _find_dataset_hashes(obj, found):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, str) and "dataset" in key.lower() and "sha" in key.lower():
                found.append(value)
            else:
                _find_dataset_hashes(value, found)
    elif isinstance(obj, list):
        for item in obj:
            _find_dataset_hashes(item, found)


def check_manifest(contexts_path, dataset_sha):
    """Stop if the contexts were made from another version of the dataset."""
    path = Path(contexts_path).with_name("contexts.manifest.json")
    if not path.exists():
        print("warning: no contexts.manifest.json, cannot check the dataset version")
        return
    found = []
    _find_dataset_hashes(json.loads(path.read_text(encoding="utf-8")), found)
    if not found:
        print("warning: the manifest has no dataset hash, cannot check the dataset version")
    elif dataset_sha not in found:
        raise SystemExit("The contexts were built from another dataset version.\n  dataset : %s\n  manifest: %s\n"
                         "Rebuild the contexts or use the same dataset file." % (dataset_sha, found[0]))


def load_contexts(path):
    contexts = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                contexts[(r["alert_id"], r["mode"])] = r.get("context") or ""
    return contexts


def build_prompt(h, alert, guide, actions, max_chars, context=""):
    """The harness prompt for one alert, with the context block before <alert> when there is one."""
    visible = {k: alert[k] for k in h.INPUT_FIELDS if alert.get(k) not in (None, "")}
    raw = visible.get("raw_log")
    if raw is not None:
        raw = raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False)
        visible["raw_log"] = raw[:max_chars]
    prompt = h.PROMPT.format(guide=guide, examples="", evidence_key="", verdicts=list(h.VERDICTS),
                             severities=list(h.SEVERITIES), actions=actions,
                             alert=json.dumps(visible, ensure_ascii=False))
    context = (context or "").strip().replace("<", "(").replace(">", ")")
    if context:
        i = prompt.rfind("\n<alert>\n")
        block = CTX_OPEN + "\n" + context + "\n" + CTX_CLOSE
        prompt = prompt[:i + 1] + block + "\n\n" + prompt[i + 1:]
    return prompt


def token_counter(exact):
    if exact:
        from transformers import AutoTokenizer
        tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-1.5B-Instruct")
        return lambda text: len(tok(text)["input_ids"])
    return lambda text: int(len(text) / 3.0) + 1  # cautious estimate


def load_done(path):
    done = {}
    if Path(path).exists():
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    r = json.loads(line)
                    if not r.get("error"):
                        done[r["alert_id"]] = r
    return done


def run_mode(h, mode, alerts, contexts, args, guide, actions, params, count_tokens, out_path):
    done = load_done(out_path)
    todo = [a for a in alerts if a["id"] not in done]
    stats = {"calls": 0, "empty_context": 0, "too_long": 0, "max_tokens_est": 0}
    errors_in_row, start = 0, time.perf_counter()
    for i, alert in enumerate(todo, 1):
        context = "" if mode == "none" else contexts.get((alert["id"], mode))
        if mode != "none" and context is None:
            raise SystemExit("No context for %s in mode %s in the contexts file." % (alert["id"], mode))
        stats["empty_context"] += mode != "none" and not (context or "").strip()
        prompt = build_prompt(h, alert, guide, actions, args.max_chars, context)
        n_tok = count_tokens(prompt)
        stats["max_tokens_est"] = max(stats["max_tokens_est"], n_tok)
        stats["too_long"] += n_tok > MAX_PROMPT_TOKENS
        t0 = time.perf_counter()
        result, error = None, None
        for attempt in range(2):
            try:
                result = h.generate(prompt, args.model, params)
                break
            except Exception as exc:  # Ollama stopped, timeout...
                error = "%s: %s" % (type(exc).__name__, str(exc)[:200])
                time.sleep(5)
        latency = time.perf_counter() - t0
        stats["calls"] += 1
        if result is None:
            errors_in_row += 1
            row = {"alert_id": alert["id"], "mode": mode, "split": args.split, "error": error}
            if errors_in_row >= 3:
                with open(out_path, "a", encoding="utf-8", newline="\n") as f:
                    f.write(json.dumps(row) + "\n")
                raise SystemExit("3 failed calls in a row (%s). Is Ollama running and the model created?" % error)
        else:
            errors_in_row = 0
            answer = h.parse_answer(result["text"])
            row = {"alert_id": alert["id"], "mode": mode, "split": args.split,
                   "verdict": h.norm(answer["verdict"]) if answer else None,
                   "technique": answer.get("mitre_technique") if answer else None,
                   "severity": answer.get("severity") if answer else None,
                   "action": answer.get("recommended_action") if answer else None,
                   "valid_json": answer is not None, "latency_s": round(latency, 2),
                   "ttft_s": result.get("ttft_s"), "tokens_per_s": result.get("tokens_per_s"),
                   "prompt_tokens": n_tok, "answer": answer, "raw": result["text"]}
        with open(out_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        elapsed = time.perf_counter() - start
        eta = elapsed / i * (len(todo) - i)
        print("  %s %s: %d/%d  (about %d min left)    " % (mode, args.split, i, len(todo), eta / 60), end="\r", flush=True)
    print()
    return stats


def summarise(h, mode, alerts, out_path, attack_ids):
    done = load_done(out_path)
    golds = [a for a in alerts if a["id"] in done]
    preds = [done[a["id"]].get("answer") for a in golds]
    row = {"mode": mode, "n": len(golds)}
    if golds:
        row.update(h.score(golds, preds, attack_ids))
    return row


def run(args, h=None):
    h = h or load_harness(args.slm_dir)
    dataset_sha = sha256_file(args.dataset)
    print("dataset SHA-256:", dataset_sha)
    check_manifest(args.contexts, dataset_sha)
    with open(args.dataset, encoding="utf-8-sig") as f:
        everything = [json.loads(line) for line in f if line.strip()]
    alerts = [a for a in everything if a.get("split") == args.split]
    if not alerts:
        raise SystemExit("No alert in split %r." % args.split)
    alerts = alerts[:args.limit]
    actions = [a.strip() for a in args.actions.split(",")] if args.actions else sorted(
        {str(a) for x in everything for k in ("recommended_action", "acceptable_actions") for a in h.as_list(x.get(k))})
    guide = Path(args.guide).read_text(encoding="utf-8")
    params = {"temperature": 0, "seed": 42, "max_tokens": args.max_tokens, "response_format": {"type": "json_object"}}
    contexts = load_contexts(args.contexts)
    attack_ids = h.load_attack_ids(args.attack) if args.attack else None
    count_tokens = token_counter(args.exact_tokens)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    modes = [m.strip() for m in args.modes.split(",")]
    for m in modes:
        if m not in MODES:
            raise SystemExit("Unknown mode %r (choose from %s)." % (m, ", ".join(MODES)))

    if not args.no_warmup:
        h.generate("Reply with {}", args.model, params)  # loads the model, like the harness
    summary = []
    for mode in modes:
        out_path = out_dir / ("predictions_%s_%s.jsonl" % (mode, args.split))
        stats = run_mode(h, mode, alerts, contexts, args, guide, actions, params, count_tokens, out_path)
        row = summarise(h, mode, alerts, out_path, attack_ids)
        row.update({"empty_contexts": stats["empty_context"], "prompts_too_long": stats["too_long"],
                    "max_prompt_tokens": stats["max_tokens_est"]})
        summary.append(row)
        if stats["too_long"]:
            print("  WARNING: %d prompts are over %d tokens (max %d). Ollama cuts the start of the prompt, "
                  "which is the guide. Use a smaller k or shorter contexts before trusting this mode."
                  % (stats["too_long"], MAX_PROMPT_TOKENS, stats["max_tokens_est"]))
    cols = ["mode", "n"] + [k for k in SUMMARY_KEYS] + ["empty_contexts", "prompts_too_long", "max_prompt_tokens"]
    with open(out_dir / ("summary_%s.csv" % args.split), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(summary)
    print("\nsplit %s, %d alerts per mode" % (args.split, len(alerts)))
    print("%-8s %4s %6s %6s %7s %8s %9s %8s" % ("mode", "n", "acc", "3-cls", "recTP", "techExact", "techParent", "invalid"))
    for r in summary:
        if r["n"]:
            print("%-8s %4d %6.2f %6.2f %7.2f %8.2f %9.2f %8.2f" % (
                r["mode"], r["n"], r["accuracy"], r["verdict_3class_acc"], r["recall"],
                r["technique_exact_acc"], r["technique_parent_acc"], r["invalid_rate"]))
    print("Files in", out_dir)
    return summary


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", required=True, choices=("train", "val", "test"))
    ap.add_argument("--modes", default=",".join(MODES))
    ap.add_argument("--limit", type=int, help="number of alerts, for a quick trial")
    ap.add_argument("--model", default="cybersoc-slm-adv")
    ap.add_argument("--dataset", default=str(ROOT / "data/eval/soc_alerts_labeled.jsonl"))
    ap.add_argument("--contexts", default=str(ROOT / "data/eval/contexts.jsonl"))
    ap.add_argument("--guide", default=str(ROOT / "slm/guide_prompt.txt"))
    ap.add_argument("--slm-dir", default=str(ROOT / "slm"))
    ap.add_argument("--actions", help="allowed actions separated by commas (default: vocabulary of the dataset, like the harness)")
    ap.add_argument("--attack", help="enterprise-attack.json, to count invented technique ids")
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--max-tokens", type=int, default=200)
    ap.add_argument("--exact-tokens", action="store_true", help="count prompt tokens with the Qwen tokenizer (downloads it once)")
    ap.add_argument("--no-warmup", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "results/e3"))
    return ap.parse_args(argv)


if __name__ == "__main__":
    run(parse_args())
"""Runs the retriever once per alert and saves the contexts, so the model harness (Lina) needs no
Neo4j, no index and no retriever: it just reads data/eval/contexts.jsonl.

Run (project root):
    python scripts/eval/precompute_contexts.py
Outputs
    data/eval/contexts.jsonl          one line per (alert, mode): alert_id, mode, context, sources, latency_ms
    data/eval/contexts.manifest.json  dataset SHA-256, k, modes, date  (which dataset version these contexts match)
    results/context_recall.md         how often the gold technique is inside the context (true positives only)

The query is built from the alert's raw_log only (never the label, never the rule name). By default it keeps
only the revealing Sysmon fields (process, command line, parent, file, registry key...) and drops the noise
(ids, hashes, versions); --query-style raw uses the whole log instead.
Mode "none" is written with an empty context, so the harness treats all four modes the same way.
"""
import argparse, hashlib, json, re, sys
from collections import defaultdict
from datetime import date
from pathlib import Path
sys.path.insert(0, "src")
from cybersoc.rag.retriever import Retriever

MODES = ("none", "vector", "graph", "hybrid")


KEYS = """RuleName EventType UtcTime ProcessGuid ProcessGUID ProcessId Image FileVersion Description Product Company
OriginalFileName CommandLine CurrentDirectory User LogonGuid LogonId TerminalSessionId IntegrityLevel Hashes
ParentProcessGuid ParentProcessGUID ParentProcessId ParentImage ParentCommandLine ParentUser TargetObject Details NewName
TargetFilename CreationUtcTime PreviousCreationUtcTime Protocol Initiated SourceIsIpv6 SourceIp SourceHostname SourcePort
SourcePortName DestinationIsIpv6 DestinationIp DestinationHostname DestinationPort DestinationPortName ImageLoaded Signed
Signature SignatureStatus SourceProcessGuid SourceProcessGUID SourceProcessId SourceThreadId SourceImage SourceUser
TargetProcessGuid TargetProcessGUID TargetProcessId TargetImage TargetUser GrantedAccess CallTrace NewThreadId StartAddress
StartModule StartFunction PipeName Operation EventNamespace Name Query Type Consumer Filter Destination QueryName
QueryStatus QueryResults Contents Hash Archived IsExecutable State Version SchemaVersion Configuration ConfigurationFileHash
Device Binary""".split()
_SPLIT = re.compile(r"(?: |^)(?=(?:%s)=)" % "|".join(sorted(KEYS, key=len, reverse=True)))
EVENTS = {"1": "process creation", "3": "network connection", "5": "process terminated", "6": "driver loaded",
          "7": "image loaded", "8": "remote thread created", "10": "process access", "11": "file created",
          "12": "registry object created or deleted", "13": "registry value set", "14": "registry object renamed",
          "15": "file stream created", "17": "pipe created", "18": "pipe connected", "19": "WMI filter",
          "20": "WMI consumer", "21": "WMI binding", "22": "DNS query", "23": "file deleted"}
# the fields that say what happened, with the words used in the query
FIELDS = [("Image", "process"), ("CommandLine", "command line"), ("ParentImage", "parent process"),
          ("ParentCommandLine", "parent command line"), ("Description", "description"),
          ("OriginalFileName", "original file name"), ("TargetImage", "target process"),
          ("SourceImage", "source process"), ("GrantedAccess", "access"), ("TargetFilename", "file"),
          ("TargetObject", "registry key"), ("Details", "registry value"), ("NewName", "new name"),
          ("ImageLoaded", "module loaded"), ("PipeName", "pipe"), ("QueryName", "DNS query"),
          ("DestinationHostname", "destination host"), ("DestinationIp", "destination ip"),
          ("DestinationPort", "destination port"), ("StartFunction", "start function"), ("Operation", "operation"),
          ("Consumer", "WMI consumer"), ("Filter", "WMI filter"), ("Destination", "destination"), ("Query", "query")]


def parse_fields(raw):
    out = {}
    for part in _SPLIT.split(raw):
        if "=" in part:
            k, v = part.split("=", 1)
            if k in KEYS:
                out.setdefault(k, v.strip())
    return out


def make_query(row, max_chars, style="fields"):
    raw = " ".join(str(row["raw_log"]).split())
    if style == "fields":
        f = parse_fields(raw)
        parts = [f"{label}: {f[k][:300]}" for k, label in FIELDS if f.get(k)]
        if parts:
            m = re.search(r"EventID=(\d+)", raw)
            event = EVENTS.get(m.group(1), "event") if m else "event"
            return (f"Sysmon {event}. " + ". ".join(parts))[:max_chars]
    return raw[:max_chars]


def build_contexts(retriever, rows, modes=MODES, k=5, max_chars=1500, style="fields"):
    out = []
    for i, row in enumerate(rows, 1):
        q = make_query(row, max_chars, style)
        for mode in modes:
            res = retriever.retrieve(q, mode, k)
            out.append({"alert_id": row["id"], "mode": mode, "context": res["context"],
                        "sources": res["sources"], "latency_ms": res["latency_ms"],
                        **({"warning": res["warning"]} if "warning" in res else {})})
        if i % 50 == 0:
            print(f"  {i}/{len(rows)} alerts")
    return out


def _keys(retriever, src):
    keys = {src["id"]}
    if src["type"] == "sigma_rule":
        keys |= set(retriever.by_id.get(src["id"], {}).get("meta", {}).get("techniques", []))
    return keys


def context_recall(retriever, rows, ctx_rows):
    """Share of true-positive alerts whose gold technique is in the context.
    exact: same technique id. family: same parent id (T1003 for T1003.001)."""
    gold = {r["id"]: (r["mitre_technique"], r["split"]) for r in rows if r["verdict"] == "true_positive"}
    stats = defaultdict(lambda: [0, 0, 0])      # (mode, split) -> [n, exact, family]
    for c in ctx_rows:
        if c["alert_id"] not in gold:
            continue
        g, split = gold[c["alert_id"]]
        keys = set().union(*[_keys(retriever, s) for s in c["sources"]]) if c["sources"] else set()
        base = {k.split(".")[0] for k in keys}
        for sp in (split, "all"):
            st = stats[(c["mode"], sp)]
            st[0] += 1
            st[1] += g in keys
            st[2] += g.split(".")[0] in base
    return stats


def to_markdown(stats, modes, k):
    L = [f"## Gold technique in the retrieved context (true-positive alerts, k={k})", "",
         "exact = same technique id; family = same parent technique (T1003 for T1003.001). "
         "Old Sigma tags that were renumbered in ATT&CK are not counted, so these numbers are a lower bound.", "",
         "| mode | split | alerts | exact | family |", "|---|---|---|---|---|"]
    for m in modes:
        for sp in ("train", "val", "test", "all"):
            n, ex, fa = stats.get((m, sp), [0, 0, 0])
            if n:
                L.append(f"| {m} | {sp} | {n} | {ex / n:.2f} | {fa / n:.2f} |")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/eval/soc_alerts_labeled.jsonl")
    ap.add_argument("--out", default="data/eval/contexts.jsonl")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--modes", nargs="+", default=list(MODES), choices=MODES)
    ap.add_argument("--max-chars", type=int, default=1500)
    ap.add_argument("--query-style", default="fields", choices=("fields", "raw"))
    a = ap.parse_args()
    data = Path(a.data)
    rows = [json.loads(l) for l in open(data, encoding="utf-8") if l.strip()]
    retriever = Retriever()
    retriever.retrieve("warm up", "vector", 1)
    ctx = build_contexts(retriever, rows, a.modes, a.k, a.max_chars, a.query_style)
    fallbacks = sum(1 for c in ctx if "warning" in c)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for c in ctx:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    json.dump({"dataset": str(data).replace("\\", "/"), "dataset_sha256": hashlib.sha256(data.read_bytes()).hexdigest(),
               "alerts": len(rows), "modes": a.modes, "k": a.k, "max_chars": a.max_chars, "query_style": a.query_style,
               "graph_source": retriever.graph_status(), "built": str(date.today())},
              open(out.with_suffix(".manifest.json"), "w"), indent=1)
    md = to_markdown(context_recall(retriever, rows, ctx), a.modes, a.k)
    Path("results").mkdir(exist_ok=True)
    Path("results/context_recall.md").write_text(md, encoding="utf-8")
    print(md)
    print(f"{len(ctx)} contexts written to {out}  (graph source: {retriever.graph_status()})")
    if fallbacks:
        print(f"WARNING: {fallbacks} contexts fell back to vector (graph problem). Fix and rerun.")


if __name__ == "__main__":
    main()
import json, re, hashlib
from collections import Counter, defaultdict
from pathlib import Path

MAP = Path("data/interim/file_technique_map.json")
EVENTS = Path("data/interim/evtx_events.jsonl")
OUT = Path("data/interim/alerts_attack_candidates.jsonl")
MULTI = Path("data/interim/files_multi_technique.txt")
CAP = 10  # max alerts per file, so no file dominates

DROP = {"RuleName", "UtcTime", "ProcessGuid", "ParentProcessGuid",
        "LogonGuid", "CreationUtcTime"}

def hinted_ids(path):
    stem = Path(path).stem.lower()
    m = re.search(r"sysmon[_ ]((?:\d+[_ ]?)+)", stem)
    return set(re.findall(r"\d+", m.group(1))) if m else None

def render(e):
    parts = [f"EventID={e['event_id']}", f"Provider={e['provider']}"]
    for k, v in e["fields"].items():
        if v and k not in DROP:
            parts.append(f"{k}={v[:300]}")
    return " ".join(parts)

def source_of(e):
    p = (e["provider"] or "").lower()
    if "sysmon" in p:
        return "sysmon"
    if (e["channel"] or "").lower() == "security":
        return "windows_security"
    return e["channel"] or "other"

def split_of(path):
    h = int(hashlib.sha256(path.encode()).hexdigest(), 16) % 100
    return "train" if h < 70 else "val" if h < 85 else "test"

def main():
    fmap = json.load(open(MAP, encoding="utf-8"))
    use = {p: v["technique_ids"][0] for p, v in fmap.items()
           if len(v["technique_ids"]) == 1}
    multi = [p for p, v in fmap.items() if len(v["technique_ids"]) > 1]
    MULTI.write_text("\n".join(f"{p}  {fmap[p]['technique_ids']}" for p in multi),
                     encoding="utf-8")

    by_file = defaultdict(list)
    with open(EVENTS, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e["source_file"] in use:
                by_file[e["source_file"]].append(e)

    rows, no_events = [], []
    for path in sorted(use):
        evs = sorted(by_file[path], key=lambda e: e["time"])
        hint = hinted_ids(path)
        kept = [e for e in evs if hint and e["event_id"] in hint]
        flt = f"event_ids {sorted(hint)}" if kept else "all events (no usable name hint)"
        if not kept:
            kept = evs
        if not kept:
            no_events.append(path)
            continue
        for e in kept[:CAP]:
            f = e["fields"]
            rows.append({
                "source": source_of(e),
                "raw_log": render(e),
                "host": e["computer"],
                "user": f.get("User") or f.get("SubjectUserName") or f.get("TargetUserName"),
                "ip": f.get("SourceIp") or f.get("IpAddress") or f.get("DestinationIp"),
                "timestamp": e["time"],
                "verdict": "true_positive",
                "mitre_technique": use[path],
                "severity": None,
                "recommended_action": None,
                "group": path,
                "split": split_of(path),
                "label_source": "sbousseaden_sheet",
                "event_filter": flt,
                "needs_review": True,
            })
    for i, r in enumerate(rows, 1):
        r["id"] = f"E{i:05d}"
    with open(OUT, "w", encoding="utf-8") as out:
        for r in rows:
            out.write(json.dumps(r) + "\n")

    print(f"files used (exactly 1 technique): {len(use)} | skipped multi-technique: {len(multi)}")
    print(f"files with no events: {len(no_events)}")
    print(f"alerts written: {len(rows)}")
    print("alerts per split:", dict(Counter(r["split"] for r in rows)))
    print("files per split:", dict(Counter(split_of(p) for p in use)))
    print("alerts per technique (top 10):", Counter(r["mitre_technique"] for r in rows).most_common(10))
    print("filter used:", dict(Counter(r["event_filter"].split(" [")[0] for r in rows)))

if __name__ == "__main__":
    main()
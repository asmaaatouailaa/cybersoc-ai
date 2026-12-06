"""False positives = harmless admin actions that a Sigma rule flagged anyway.

Input : data/interim/sigma_hits_admin.json   (chainsaw on data/raw/admin/clean)
Output: data/interim/alerts_fp_sigma.jsonl
Per guide v1: verdict false_positive, technique NONE, severity low, action no_action.
The rule that fired goes in its own column, never in raw_log.
Info-level rules are skipped (too weak to count as an alert). Cap: CAP_RULE per rule.
"""
import json, random, re
from collections import Counter, defaultdict
from pathlib import Path

from build_batch1 import GIVEAWAYS, keypoints, normalize
from build_attack_alerts_sigma import event_fields, source_of, LEVELS, SIGMA_TO_LEVEL, DROP
from prepare_capture import Anonymizer

HITS = Path("data/interim/sigma_hits_admin.json")
OUT = Path("data/interim/alerts_fp_sigma.jsonl")
CAP_RULE, SEED = 8, 42
POLICY_VERSION = "guide-v1-fp-default"


def main():
    hits = json.load(open(HITS, encoding="utf-8"))
    events, skipped = {}, Counter()
    for h in hits:
        if str(h.get("level", "")).lower() in ("info", "informational"):
            skipped["info level"] += 1
            continue
        ev = h.get("document", {}).get("data", {}).get("Event")
        if not ev or "System" not in ev:
            skipped["no event data"] += 1
            continue
        path = h["document"].get("path", "").replace("\\", "/")
        key = (path, ev["System"].get("EventRecordID"))
        e = events.setdefault(key, {"ev": ev, "rules": [], "levels": []})
        e["rules"].append(h.get("name", ""))
        e["levels"].append(SIGMA_TO_LEVEL.get(str(h.get("level", "")).lower(), "low"))

    anon = Anonymizer([{"computer": e["ev"]["System"].get("Computer", ""), "fields": event_fields(e["ev"])}
                       for e in events.values()])
    rng, items = random.Random(SEED), list(events.items())
    rng.shuffle(items)
    per_rule, rows = Counter(), []
    for (path, _), e in sorted(items, key=lambda x: -max(LEVELS.index(l) for l in x[1]["levels"])):
        if per_rule[e["rules"][0]] >= CAP_RULE:
            continue
        per_rule[e["rules"][0]] += 1
        ev, s = e["ev"], e["ev"]["System"]
        f = event_fields(ev)
        prov = (s.get("Provider_attributes") or (s.get("Provider") or {}).get("#attributes") or {}).get("Name")
        raw = f"EventID={s.get('EventID')} Provider={prov}" + "".join(
            f" {k}={v[:300]}" for k, v in f.items() if v and k not in DROP)
        exe = (f.get("Image") or f.get("SourceImage") or "unknown").split("\\")[-1].lower()
        ip = f.get("SourceIp") or f.get("DestinationIp")
        r0 = {"id": "x", "group": f"admin/{exe}", "raw_log": anon(raw), "host": anon(s.get("Computer", "")),
              "user": anon(f["User"]) if f.get("User") else None, "ip": anon(ip) if ip else None,
              "timestamp": (s.get("TimeCreated_attributes") or (s.get("TimeCreated") or {}).get("#attributes") or {}).get("SystemTime", ""),
              "source": source_of(prov, s.get("Channel"))}
        n = normalize(r0, r0["id"])
        words = [w for w in GIVEAWAYS if w in n["raw_log"].lower()]
        rows.append({"id": "", "source": n["source"], "raw_log": n["raw_log"], "host": n["host"],
                     "user": n["user"] or "NONE", "ip": n["ip"] or "NONE", "timestamp": n["timestamp"],
                     "verdict": "false_positive", "mitre_technique": "NONE", "tactic": "NONE",
                     "severity": "low", "recommended_action": "no_action", "acceptable_actions": ["no_action"],
                     "explanation_keypoints": keypoints(n["raw_log"]),
                     "sigma_rule": " | ".join(dict.fromkeys(e["rules"])),
                     "sigma_level": max(e["levels"], key=LEVELS.index), "group_id": f"admin/{exe}",
                     "origin": "own_capture", "labeler": "script", "label_source": "own_capture:admin+sigma",
                     "policy_version": POLICY_VERSION, "needs_review": True, "giveaway_words": words})
    rows.sort(key=lambda r: (r["group_id"], r["timestamp"]))
    for i, r in enumerate(rows, 1):
        r["id"] = f"FP-{i:04d}"
    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    blob = "\n".join(r["raw_log"] + r["host"] + r["user"] for r in rows)
    leaks = [x for x in list(anon.hosts) + list(anon.users) if x.lower() in blob.lower()]
    print(f"hits: {len(hits)} | distinct events: {len(events)} | skipped: {dict(skipped)}")
    print(f"false_positive alerts written: {len(rows)} -> {OUT}")
    print("groups:", len({r['group_id'] for r in rows}), "| rules:", len(per_rule))
    print("sigma level:", dict(Counter(r["sigma_level"] for r in rows)))
    print("by event id:", dict(Counter(r["raw_log"].split()[0] for r in rows)))
    print("top rules:", per_rule.most_common(6))
    print("rows with scenario-revealing words:", sum(bool(r["giveaway_words"]) for r in rows))
    print("LEAK CHECK (must be empty):", leaks)


if __name__ == "__main__":
    main()
import json, random
random.seed(1)
rows = [json.loads(l) for l in open("data/interim/alerts_attack_candidates.jsonl", encoding="utf-8")]
for kind in ("event_ids", "all events"):
    pool = [r for r in rows if r["event_filter"].startswith(kind)]
    print("=====", kind, len(pool))
    for r in random.sample(pool, 12):
        print(r["id"], r["mitre_technique"], r["group"].split("/")[-1])
        print("   ", r["raw_log"][:260])
"""Builds data/processed/vector/technique_aliases.json: old ATT&CK technique id -> current id.

ATT&CK renumbers techniques (T1562.001 -> T1685, T1086 -> T1059.001 ...). Many Sigma rules still carry the
old tags, so without this map a rule about "disable defender" points to a technique that no longer exists.
The retriever applies the map when it loads, so you do NOT need to rebuild the index.

Run (project root):
    python scripts/rag/make_technique_aliases.py
    python scripts/rag/make_technique_aliases.py --stix data/raw/enterprise-attack.json --out data/processed/vector/technique_aliases.json
"""
import argparse, json
from pathlib import Path


def build_aliases(objs):
    by = {o["id"]: o for o in objs}

    def tid(o):
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                return r.get("external_id")

    step = {}
    for o in objs:
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by":
            old, new = by.get(o["source_ref"]), by.get(o["target_ref"])
            if old and new and old["type"] == "attack-pattern" and new["type"] == "attack-pattern":
                step[old["id"]] = new["id"]

    out = {}
    for old_ref in step:
        cur, seen = old_ref, set()
        while cur in step and cur not in seen:           # follow chains: A -> B -> C
            seen.add(cur); cur = step[cur]
        a, b = tid(by[old_ref]), tid(by[cur])
        if a and b and a != b and not by[cur].get("revoked"):
            out[a] = b
    return dict(sorted(out.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stix", default="data/raw/enterprise-attack.json")
    ap.add_argument("--out", default="data/processed/vector/technique_aliases.json")
    a = ap.parse_args()
    objs = json.load(open(a.stix, encoding="utf-8"))["objects"]
    al = build_aliases(objs)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    json.dump(al, open(a.out, "w", encoding="utf-8", newline="\n"), indent=0)
    print(f"{len(al)} renumbered techniques written to {a.out}")
    for k in ("T1562.001", "T1070.001", "T1086", "T1574.002"):
        print(f"   {k} -> {al.get(k, '-')}")


if __name__ == "__main__":
    main()
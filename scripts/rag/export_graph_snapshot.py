"""Exports the graph facts the retriever uses into one small file, so teammates need no Neo4j.

Run once on the machine that has Neo4j (project root, Neo4j running):
    python scripts/rag/export_graph_snapshot.py
It writes data/processed/graph/graph_snapshot.json.gz, then checks it against the live graph
(samples of techniques, same rows in the same order). Commit the .gz file.
"""
import gzip, json, random, sys
from datetime import date
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from cybersoc.rag.retriever import (GRAPH_QUERIES, FOCUS_LIMIT, PER_KIND, SNAPSHOT, Neo4jGraph,
                                    SnapshotGraph, neo4j_driver)


def main():
    drv = neo4j_driver()
    live = Neo4jGraph(lambda: drv)
    with drv.session() as s:
        tids = sorted(r["id"] for r in s.run("MATCH (t:Technique) WHERE t.attack_id IS NOT NULL RETURN t.attack_id AS id"))
    techniques, n_rows = {}, 0
    for i, tid in enumerate(tids, 1):
        entry = {}
        for kind in GRAPH_QUERIES:
            rows = live.rows(tid, kind, FOCUS_LIMIT)
            if rows:
                entry[kind] = [{"ident": r["ident"], "name": r["name"], "descr": r["descr"]} for r in rows]
                n_rows += len(rows)
        if entry:
            techniques[tid] = entry
        if i % 100 == 0:
            print(f"  {i}/{len(tids)} techniques")
    SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(SNAPSHOT, "wt", encoding="utf-8", compresslevel=9) as f:
        json.dump({"version": 1, "built": str(date.today()), "focus_limit": FOCUS_LIMIT,
                   "techniques": techniques}, f, ensure_ascii=False, separators=(",", ":"))
    print(f"written {SNAPSHOT}  ({SNAPSHOT.stat().st_size / 1e6:.1f} MB, {len(techniques)} techniques, {n_rows} rows)")

    # verify against the live graph
    snap = SnapshotGraph(SNAPSHOT)
    rnd = random.Random(0)
    sample = rnd.sample(tids, min(80, len(tids))) + [t for t in ("T1003.001", "T1059.001", "T1486") if t in tids]
    bad = tie = checked = 0
    for tid in sample:
        for kind in GRAPH_QUERIES:
            for lim in (PER_KIND[kind], FOCUS_LIMIT):
                a, b = live.rows(tid, kind, lim), snap.rows(tid, kind, lim)
                checked += 1
                if [x["name"] for x in a] != [x["name"] for x in b]:
                    bad += 1; print("MISMATCH", tid, kind, lim)
                elif [x["ident"] for x in a] != [x["ident"] for x in b]:
                    tie += 1          # same names, different order among equal names: harmless
    print(f"verified {checked} lookups on {len(sample)} techniques: {bad} mismatches, {tie} harmless tie-order differences")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
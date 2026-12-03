import csv, json, re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path("data/raw/evtx-attack-samples")
SHEET = Path("data/raw/evtx_mapping.csv")
STIX = Path("data/raw/enterprise-attack.json")
EVENTS = Path("data/interim/evtx_events.jsonl")
OUT = Path("data/interim/file_technique_map.json")
TODO = Path("data/interim/files_needing_manual_label.csv")
SKIP = {".vscode", "EVTX_ATT&CK_Metadata"}

def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())

def ext_id(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None

def load_attack():
    objs = json.load(open(STIX, encoding="utf-8"))["objects"]
    by_stix, by_ext, revoked_by = {}, {}, {}
    for o in objs:
        if o.get("type") == "attack-pattern" and ext_id(o):
            by_stix[o["id"]] = o
            by_ext[ext_id(o)] = o
        elif o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            revoked_by[o["source_ref"]] = o["target_ref"]
    return by_stix, by_ext, revoked_by

def resolve(tid, by_stix, by_ext, revoked_by):
    o = by_ext.get(tid)
    if o is None:
        return None, "unknown_id"
    for _ in range(5):
        if o.get("revoked") and o["id"] in revoked_by:
            o = by_stix.get(revoked_by[o["id"]])
            if o is None:
                return None, "broken_chain"
        else:
            break
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        return None, "deprecated_no_replacement"
    new = ext_id(o)
    return new, ("current" if new == tid else "remapped")

def event_stats():
    n, ids = Counter(), defaultdict(Counter)
    with open(EVENTS, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            n[e["source_file"]] += 1
            ids[e["source_file"]][e["event_id"]] += 1
    return n, ids

def main():
    by_stix, by_ext, revoked_by = load_attack()
    n_events, id_counts = event_stats()

    actual = {}
    for p in ROOT.rglob("*.evtx"):
        rel = p.relative_to(ROOT)
        if set(rel.parts) & SKIP:
            continue
        actual[rel.as_posix()] = norm(p.stem)

    info = {}
    unmatched, ambiguous, rows_no_id = [], [], []
    n_rows = 0
    with open(SHEET, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))

    for row in rows[1:]:
        if not any(c.strip() for c in row):
            continue
        n_rows += 1
        tactic = row[0].strip() if row else ""
        id_cell = row[2] if len(row) > 2 else ""
        ids = [i.replace("/", ".") for i in re.findall(r"T\d{4}(?:[./]\d{3})?", id_cell)]
        text = " ".join(row)
        nrow = norm(text)
        if not ids:
            rows_no_id.append(text[:120])

        row_files = set()
        # method 1: the real file name appears inside the row (handles spaces)
        for p, n in actual.items():
            if len(n) >= 12 and n in nrow:
                row_files.add(p)
        # method 2: a name token in the row matches a real file by suffix
        for name in re.findall(r"[A-Za-z0-9_\-\.]+?\.evtx", text, flags=re.I):
            s = norm(name[:-5])
            if len(s) < 8:
                continue
            hits = [p for p, n in actual.items() if n == s]
            if not hits:
                hits = [p for p, n in actual.items()
                        if len(n) >= 8 and (n.endswith(s) or s.endswith(n))]
            if len(hits) == 1:
                row_files.add(hits[0])
            elif len(hits) > 1:
                ambiguous.append((name, hits))
            elif not row_files:
                unmatched.append(name)

        for p in row_files:
            d = info.setdefault(p, {"tactics": set(), "ids": set()})
            d["tactics"].add(tactic)
            d["ids"].update(ids)

    result, remap, unresolved_files = {}, {}, {}
    for p in sorted(actual):
        d = info.get(p)
        if d is None:
            result[p] = {"status": "not_in_sheet", "sheet_ids": [], "technique_ids": []}
            continue
        current = []
        for tid in sorted(d["ids"]):
            new, status = resolve(tid, by_stix, by_ext, revoked_by)
            if new:
                current.append(new)
                if status == "remapped":
                    remap[tid] = new
            else:
                unresolved_files.setdefault(p, []).append(f"{tid}:{status}")
        result[p] = {
            "status": "labeled" if current else "in_sheet_no_usable_id",
            "sheet_tactics": sorted(d["tactics"]),
            "sheet_ids": sorted(d["ids"]),
            "technique_ids": sorted(set(current)),
            "label_source": "sbousseaden_sheet",
        }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    json.dump(result, open(OUT, "w", encoding="utf-8"), indent=1)

    todo = [p for p, v in result.items() if not v["technique_ids"]]
    with open(TODO, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["path", "tactic_folder", "status", "sheet_ids", "n_events",
                    "top_event_ids", "technique_id", "labeler", "notes"])
        for p in todo:
            top = " ".join(f"{k}x{c}" for k, c in id_counts[p].most_common(4))
            w.writerow([p, p.split("/")[0], result[p]["status"],
                        " ".join(result[p]["sheet_ids"]), n_events[p], top, "", "", ""])

    labeled = [p for p, v in result.items() if v["technique_ids"]]
    print(f"actual files: {len(actual)} | labeled from sheet: {len(labeled)} | "
          f"need manual label: {len(todo)}")
    print(f"events in labeled files: {sum(n_events[p] for p in labeled)} | "
          f"events in files needing labels: {sum(n_events[p] for p in todo)}")
    print(f"unmatched sheet names: {len(unmatched)} | ambiguous: {len(ambiguous)}")
    print("\n--- Files hit by IDs with no automatic replacement ---")
    for p, v in unresolved_files.items():
        print(p, v)
    print("\n--- Unmatched sheet names ---")
    for n in unmatched:
        print(n)
    print("\n--- Ambiguous ---")
    for n, h in ambiguous:
        print(n, h)
    print("\n--- 15 biggest files (events) ---")
    for p, c in n_events.most_common(15):
        print(c, p, "|", result.get(p, {}).get("technique_ids"))
    print("\nTo-do CSV written to", TODO)

if __name__ == "__main__":
    main()
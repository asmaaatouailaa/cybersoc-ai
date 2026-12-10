"""Human check of the uncertain attack labels.

  python src/cybersoc/ingestion/review_labels.py make
      -> data/eval/review_low_confidence.csv   (open in Excel, fill the 'decision' column)
  python src/cybersoc/ingestion/review_labels.py blind
      -> data/eval/blind40_sheet.csv   (the 40 blind-test alerts, NO labels: label them alone, do not open the labeled file first)
  python src/cybersoc/ingestion/review_labels.py apply --name souka
      -> applies your decisions to data/eval/soc_alerts_labeled.jsonl, re-validates, re-freezes (SHA-256)

decision column:  (empty) = accept the proposed technique | T1234 or T1234.001 = use this technique | DROP = remove the alert
"""
import argparse, csv, hashlib, json, re, sys
from pathlib import Path

from build_batch1 import POLICY, FALLBACK, ADMIN_ACCOUNTS, decide_action
from build_attack_alerts_sigma import load_attack, resolve, ext_id, LEVELS
from build_final_dataset import validate, read, MANIFEST

DS = Path("data/eval/soc_alerts_labeled.jsonl")
SHEET = Path("data/eval/review_low_confidence.csv")


def names():
    by_stix, by_ext, rev = load_attack()
    return by_stix, by_ext, rev, {k: v.get("name", "") for k, v in by_ext.items()}


def make():
    _, _, _, nm = names()
    rows = [r for r in read(DS) if r["verdict"] == "true_positive" and r["label_confidence"] == "low"]
    rows.sort(key=lambda r: (r["group_id"], r["id"]))
    with open(SHEET, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "recording", "rule_that_fired", "event", "proposed_technique (from the rule)",
                    "proposed_name", "recording_label (sheet)", "sheet_name", "decision", "note"])
        for r in rows:
            sh = r["sheet_technique"][0] if r["sheet_technique"] else ""
            w.writerow([r["id"], r["group_id"].split("/")[-1], r["sigma_rule"][:90], r["raw_log"][:260],
                        r["mitre_technique"], nm.get(r["mitre_technique"], ""), sh, nm.get(sh, ""), "", ""])
    print(f"{len(rows)} rows to review -> {SHEET}")


def blind():
    path = DS.parent / "soc_alerts_blind40.jsonl"
    rows = read(path)
    with open(DS.parent / "blind40_sheet.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "source", "raw_log", "host", "user", "ip", "timestamp",
                    "verdict (true_positive/false_positive/benign)", "technique (T1234.001, NONE if not an attack)",
                    "severity (low/medium/high/critical)",
                    "action (block_ip/isolate_host/disable_user/reset_password_ticket/quarantine_file/create_ticket/no_action)",
                    "note"])
        for r in rows:
            w.writerow([r["id"], r["source"], r["raw_log"], r["host"], r["user"], r["ip"], r["timestamp"], "", "", "", "", ""])
    print(f"{len(rows)} alerts -> {DS.parent / 'blind40_sheet.csv'}")


def apply(name):
    by_stix, by_ext, rev, _ = names()
    rows = read(DS)
    dec = {}
    with open(SHEET, encoding="utf-8-sig", newline="") as f:
        for d in csv.DictReader(f):
            dec[d["id"]] = (d["decision"] or "").strip().upper()
    out, c, bad = [], {"accepted": 0, "changed": 0, "dropped": 0, "left": 0}, []
    for r in rows:
        if r["id"] not in dec:
            out.append(r); continue
        d = dec[r["id"]]
        if d == "DROP":
            c["dropped"] += 1; continue
        if d:
            if not re.fullmatch(r"T\d{4}(\.\d{3})?", d):
                bad.append((r["id"], d)); out.append(r); continue
            cur = resolve(d, by_stix, by_ext, rev)
            if cur is None:
                bad.append((r["id"], d)); out.append(r); continue
            if cur != r["mitre_technique"]:
                o = by_ext[cur]
                r["mitre_technique"] = cur
                r["tactic"] = o["kill_chain_phases"][0]["phase_name"] if o.get("kill_chain_phases") else r["tactic"]
                sev = max(LEVELS.index(r.get("sigma_level") or "low"), LEVELS.index("medium"))
                if r["tactic"] in ("credential-access", "lateral-movement"):
                    sev = LEVELS.index("critical")
                r["severity"] = LEVELS[sev]
                _, prim, acc = POLICY.get(r["tactic"], FALLBACK)
                bare = (r["user"] or "").split("\\")[-1].lower()
                r["recommended_action"], r["acceptable_actions"] = decide_action(
                    prim, acc, r["host"], r["user"], r["ip"], r["raw_log"], bare in ADMIN_ACCOUNTS)
                c["changed"] += 1
            else:
                c["accepted"] += 1
        else:
            c["accepted"] += 1
        r.update(label_confidence="reviewed", labeler=name, needs_review=False,
                 label_source=r["label_source"] + "+human")
        out.append(r)
    if bad:
        print("INVALID decisions (fix these in the sheet, nothing written):", bad); sys.exit(1)
    err, warn = validate(out)
    print(c, "| rows now:", len(out))
    if err:
        print("ERRORS:", *err[:15], sep="\n  "); sys.exit(1)
    with open(DS, "w", encoding="utf-8") as f:
        for r in out:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    sha = hashlib.sha256(DS.read_bytes()).hexdigest()
    m = json.load(open(MANIFEST)); m.update(rows=len(out), sha256=sha, reviewed_by=name)
    json.dump(m, open(MANIFEST, "w"), indent=1)
    print("written", DS, "\nSHA-256:", sha)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["make", "blind", "apply"])
    ap.add_argument("--name", default="souka")
    a = ap.parse_args()
    {"make": make, "blind": blind}[a.mode]() if a.mode != "apply" else apply(a.name.lower())
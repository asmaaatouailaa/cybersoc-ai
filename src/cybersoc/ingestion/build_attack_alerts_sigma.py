"""Attack alerts = events that a Sigma rule fired on (Chainsaw hits), labelled per guide v1.

Inputs : data/interim/sigma_hits_attack.json        (chainsaw hunt ... --json)
         data/interim/file_technique_map.json       (build_technique_map.py: label of each recording)
         data/raw/enterprise-attack.json
Outputs: data/interim/alerts_attack_sigma.jsonl     (alerts, same fields as soc_alerts_batch1_50)
         data/interim/label_review_queue.csv        (rows a human must check)

Label logic (rule = evidence about THIS event, sheet = evidence about the whole recording):
  agree         sheet and rule technique are the same or parent/child -> keep the more specific one
  rule_only     recording has no sheet label -> use the rule's technique
  sheet_only    rule has no technique tag -> use the sheet's technique
  disagree      they conflict -> use the rule's technique, a human decides
  multi         rule tags several unrelated techniques -> first one, a human decides
Severity/action are provisional defaults (guide v1), every row needs_review.
"""
import csv, json, random, re
from collections import Counter, defaultdict
from pathlib import Path

from build_batch1 import POLICY, FALLBACK, ADMIN_ACCOUNTS, GIVEAWAYS, decide_action, keypoints, normalize

HITS = Path("data/interim/sigma_hits_attack.json")
FMAP = Path("data/interim/file_technique_map.json")
STIX = Path("data/raw/enterprise-attack.json")
OUT = Path("data/interim/alerts_attack_sigma.jsonl")
QUEUE = Path("data/interim/label_review_queue.csv")
CAP_FILE, CAP_RULE, SEED = 6, 15, 42      # max alerts per recording / per rule (so a few files cannot dominate)
DROP = {"RuleName", "UtcTime", "ProcessGuid", "ParentProcessGuid", "LogonGuid", "CreationUtcTime"}
LEVELS = ["low", "medium", "high", "critical"]
SIGMA_TO_LEVEL = {"informational": "low", "info": "low", "low": "low", "medium": "medium",
                  "high": "high", "critical": "critical"}
POLICY_VERSION = "guide-v1-sigma-default"


# ---------- ATT&CK ----------
def ext_id(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")


def load_attack():
    by_stix, by_ext, revoked_by = {}, {}, {}
    for o in json.load(open(STIX, encoding="utf-8"))["objects"]:
        if o.get("type") == "attack-pattern" and ext_id(o):
            by_stix[o["id"]] = o
            by_ext[ext_id(o)] = o
        elif o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            revoked_by[o["source_ref"]] = o["target_ref"]
    return by_stix, by_ext, revoked_by


def resolve(tid, by_stix, by_ext, revoked_by):
    """Retired technique ID -> current ID via ATT&CK's own revoked-by links; None if impossible."""
    o = by_ext.get(tid)
    for _ in range(5):
        if o is None:
            return None
        if o.get("revoked") and o["id"] in revoked_by:
            o = by_stix.get(revoked_by[o["id"]])
        else:
            break
    if o is None or o.get("revoked") or o.get("x_mitre_deprecated"):
        return None
    return ext_id(o)


# ---------- Chainsaw record -> event ----------
def val(v):
    if isinstance(v, dict):
        v = v.get("#text", json.dumps(v))
    return "" if v is None else str(v)


def event_fields(ev):
    fields = {}
    ed = ev.get("EventData")
    if isinstance(ed, dict):
        for k, v in ed.items():
            if isinstance(v, list):
                for i, x in enumerate(v, 1):
                    fields[f"Data{i}"] = val(x)
            elif k == "Data":
                fields["Data1"] = val(v)
            else:
                fields[k] = val(v)
    ud = ev.get("UserData")
    if isinstance(ud, dict):
        for sub in ud.values():
            if isinstance(sub, dict):
                fields.update({k: val(v) for k, v in sub.items() if not k.endswith("_attributes")})
    return fields


def source_of(provider, channel):
    if "sysmon" in (provider or "").lower() or "sysmon" in (channel or "").lower():
        return "sysmon"
    return "windows_security" if (channel or "").lower() == "security" else (channel or "other")


def rel_path(p):
    m = re.search(r"evtx-attack-samples[\\/](.*)", p, re.I)
    return (m.group(1) if m else p).replace("\\", "/")


def norm_key(p):
    return rel_path(str(p)).lower().lstrip("./")


def sheet_ids(v):
    """The map value may be a dict, a list or a string: return a clean list of technique IDs."""
    if isinstance(v, dict):
        v = v.get("technique_ids") or v.get("techniques") or v.get("technique") or v.get("mitre_technique") or []
    if isinstance(v, str):
        v = re.findall(r"T\d{4}(?:\.\d{3})?", v)
    return [x for x in v if isinstance(x, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", x)]


def tags_to_techniques(tags):
    techs, tactics = [], []
    for t in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t.lower())
        if m:
            techs.append(m.group(1).upper())
        elif t.lower().startswith("attack.") and not re.match(r"attack\.[ts]\d", t.lower()):
            tactics.append(t.lower()[7:].replace("_", "-"))
    return techs, tactics


def related(a, b):
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def decide_technique(sheet, rule):
    if not rule and not sheet:
        return None, "no_technique"
    if not rule:
        return sheet[0], "sheet_only"
    if not sheet:
        return rule[0], ("rule_only" if len({r.split(".")[0] for r in rule}) == 1 else "multi")
    for r in rule:
        for s in sheet:
            if related(r, s):
                return max(r, s, key=len), "agree"
    return rule[0], "disagree"


def main():
    by_stix, by_ext, revoked_by = load_attack()
    raw_map = json.load(open(FMAP, encoding="utf-8"))
    if isinstance(raw_map, list):
        raw_map = {r.get("file") or r.get("path") or r.get("name"): r for r in raw_map}
    fmap = {norm_key(k): sheet_ids(v) for k, v in raw_map.items() if k}
    print(f"sheet labels loaded for {sum(1 for v in fmap.values() if v)} recordings")
    hits = json.load(open(HITS, encoding="utf-8"))

    # 1) one entry per event (file + record id), collecting every rule that fired on it
    events = {}
    skipped = Counter()
    for h in hits:
        doc = h.get("document", {})
        ev = doc.get("data", {}).get("Event")
        if not ev or "System" not in ev:
            skipped["no event data"] += 1
            continue
        s = ev["System"]
        key = (rel_path(doc.get("path", "")), s.get("EventRecordID"))
        e = events.setdefault(key, {"ev": ev, "rules": [], "levels": [], "techs": [], "tactics": []})
        e["rules"].append(h.get("name", ""))
        e["levels"].append(SIGMA_TO_LEVEL.get(str(h.get("level", "")).lower(), "medium"))
        t, tac = tags_to_techniques(h.get("tags"))
        for x in t:
            cur = resolve(x, by_stix, by_ext, revoked_by)
            if cur is None:
                skipped[f"technique {x} unusable"] += 1
            elif cur not in e["techs"]:
                e["techs"].append(cur)
        e["tactics"] += [x for x in tac if x not in e["tactics"]]

    # 2) cap per recording (diverse rules first, higher level first), then per rule
    rng = random.Random(SEED)
    per_file = defaultdict(list)
    for key, e in events.items():
        per_file[key[0]].append((key, e))
    picked = []
    for f, lst in per_file.items():
        lst.sort(key=lambda x: (-max(LEVELS.index(l) for l in x[1]["levels"]), x[1]["rules"][0], str(x[0][1])))
        seen_rules, chosen = set(), []
        for key, e in lst:                                    # first pass: one event per distinct rule
            if e["rules"][0] not in seen_rules and len(chosen) < CAP_FILE:
                chosen.append((key, e)); seen_rules.add(e["rules"][0])
        for key, e in lst:                                    # second pass: fill up
            if (key, e) not in chosen and len(chosen) < CAP_FILE:
                chosen.append((key, e))
        picked += chosen
    rng.shuffle(picked)
    per_rule, final = Counter(), []
    for key, e in picked:
        if per_rule[e["rules"][0]] < CAP_RULE:
            per_rule[e["rules"][0]] += 1
            final.append((key, e))
    final.sort(key=lambda x: (x[0][0], str(x[0][1])))

    # 3) build alerts
    rows, queue, statuses, dropped = [], [], Counter(), 0
    for key, e in final:
        path, _ = key
        ev, s = e["ev"], e["ev"]["System"]
        sheet = fmap.get(norm_key(path), [])
        tech, status = decide_technique(sheet, e["techs"])
        statuses[status] += 1
        if tech is None:
            dropped += 1
            continue
        fields = event_fields(ev)
        provider = s.get("Provider_attributes", {}).get("Name")
        raw = f"EventID={s.get('EventID')} Provider={provider}"
        raw += "".join(f" {k}={v[:300]}" for k, v in fields.items() if v and k not in DROP)
        user = fields.get("User") or fields.get("SubjectUserName") or fields.get("TargetUserName")
        ip = fields.get("SourceIp") or fields.get("IpAddress") or fields.get("DestinationIp")
        r0 = {"id": f"SG-{len(rows) + 1:04d}", "group": path, "raw_log": raw, "host": s.get("Computer"),
              "user": user, "ip": ip,
              "timestamp": s.get("TimeCreated_attributes", {}).get("SystemTime", ""),
              "source": source_of(provider, s.get("Channel"))}
        old_user = (user or "").split("\\")[-1].lower()
        n = normalize(r0, r0["id"])

        cur = by_ext.get(tech)
        tactic = cur["kill_chain_phases"][0]["phase_name"] if cur and cur.get("kill_chain_phases") else \
            (e["tactics"][0] if e["tactics"] else None)
        sev_i = max(max(LEVELS.index(l) for l in e["levels"]), LEVELS.index("medium"))   # TP floor: medium
        if tactic in ("credential-access", "lateral-movement"):                          # guide s3
            sev_i = LEVELS.index("critical")
        _, prim, acc = POLICY.get(tactic, FALLBACK)
        act, acc = decide_action(prim, acc, n["host"], n["user"], n["ip"], n["raw_log"], old_user in ADMIN_ACCOUNTS)
        words = [w for w in GIVEAWAYS if w in n["raw_log"].lower()]
        row = {"id": n["id"], "source": n["source"], "raw_log": n["raw_log"], "host": n["host"],
               "user": n["user"] or "NONE", "ip": n["ip"] or "NONE", "timestamp": n["timestamp"],
               "verdict": "true_positive", "mitre_technique": tech, "tactic": tactic,
               "severity": LEVELS[sev_i], "recommended_action": act, "acceptable_actions": acc,
               "explanation_keypoints": keypoints(n["raw_log"]),
               "sigma_rule": " | ".join(dict.fromkeys(e["rules"])), "sigma_level": max(e["levels"], key=LEVELS.index),
               "sigma_technique": e["techs"], "sheet_technique": sheet, "label_status": status,
               "group_id": path, "origin": "public_dataset", "labeler": "script",
               "label_source": {"agree": "sigma+sheet", "sheet_only": "sheet"}.get(status, "sigma"),
               "policy_version": POLICY_VERSION, "needs_review": True, "giveaway_words": words}
        rows.append(row)
        if status != "agree" or words:
            queue.append([row["id"], path.split("/")[-1], status, " ".join(sheet), " ".join(e["techs"]), tech,
                          row["sigma_rule"][:80], " ".join(words), row["raw_log"][:160], "", "", ""])

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    with open(QUEUE, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "recording", "label_status", "sheet_technique", "rule_technique", "proposed",
                    "rule", "giveaway_words", "raw_log", "reviewer_technique", "reviewer", "note"])
        w.writerows(queue)

    matched = len({r["group_id"] for r in rows if r["sheet_technique"]})
    print(f"recordings with a sheet label that matched a hit: {matched} (if 0, the file names do not match: tell me)")
    print(f"detections: {len(hits)} | distinct events: {len(events)} | recordings with hits: {len(per_file)}")
    print(f"after caps ({CAP_FILE}/recording, {CAP_RULE}/rule): {len(final)} events | no technique, dropped: {dropped}")
    print("label_status:", dict(statuses))
    print(f"alerts written: {len(rows)} -> {OUT} | review queue: {len(queue)} rows -> {QUEUE}")
    print("recordings covered:", len({r['group_id'] for r in rows}), "| techniques:", len({r['mitre_technique'] for r in rows}))
    print("tactics:", dict(Counter(r["tactic"] for r in rows).most_common()))
    print("sigma level:", dict(Counter(r["sigma_level"] for r in rows)), "| severity:", dict(Counter(r["severity"] for r in rows)))
    print("action:", dict(Counter(r["recommended_action"] for r in rows)))
    print("top techniques:", Counter(r["mitre_technique"] for r in rows).most_common(8))
    print("rows with scenario-revealing words:", sum(bool(r["giveaway_words"]) for r in rows))
    if skipped:
        print("skipped:", dict(skipped))


if __name__ == "__main__":
    main()
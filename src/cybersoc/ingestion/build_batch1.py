"""First 50-alert batch for Lina's harness: 30 attack + 20 benign.

Inputs : data/interim/alerts_attack_candidates.jsonl   (build_alerts.py)
         data/interim/alerts_benign_candidates.jsonl   (prepare_capture.py)
         data/raw/enterprise-attack.json               (technique -> tactic)
Output : data/eval/soc_alerts_batch1_50.jsonl

Verdict and technique come from sources (EVTX sheet / own capture).
Severity and actions come from POLICY_V0, a PROVISIONAL table to be replaced by the
team's labeling guide. Every row records policy_version so it can be recomputed.
"""
import json, random, hashlib, re
from collections import Counter, defaultdict
from pathlib import Path

ATTACK = Path("data/interim/alerts_attack_candidates.jsonl")
BENIGN = Path("data/interim/alerts_benign_candidates.jsonl")
STIX = Path("data/raw/enterprise-attack.json")
OUT = Path("data/eval/soc_alerts_batch1_50.jsonl")
N_ATTACK, N_BENIGN, SEED = 30, 20, 42
# Source files whose events looked like normal activity when read on their own (manual review,
# 2026-11-29). Skipped for this debug batch only; the final dataset uses the Sigma step instead.
EXCLUDE_FILES = {
    "sysmon_13_1_persistence_via_winlogon_shell.evtx",              # LogonUI.exe start = normal
    "discovery_enum_shares_target_sysmon_3_18.evtx",                # inbound SMB, looks routine
    "tunna_iis_rdp_smb_tunneling_sysmon_3.evtx",                    # loopback SMB, looks routine
    "discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.evtx",  # pipe connect
    "sysmon_10_1_ppid_spoofing.evtx",                               # svchost start, parent not shown
    "revshell_cmd_svchost_sysmon_1.evtx",                           # svchost start, parent not shown
    "LM_sysmon_3_12_13_1_SharpRDP.evtx",                            # registry key, ambiguous
}
POLICY_VERSION = "provisional-v0"

# tactic -> (severity, primary action, acceptable actions)   severity: low|med|high|critical
POLICY_V0 = {
    "credential-access":    ("critical", "isolate_host", ["isolate_host", "reset_password_ticket"]),
    "privilege-escalation": ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "lateral-movement":     ("high", "isolate_host", ["isolate_host", "disable_user"]),
    "persistence":          ("high", "quarantine_file", ["quarantine_file", "create_ticket", "isolate_host"]),
    "execution":            ("high", "isolate_host", ["isolate_host", "quarantine_file"]),
    "command-and-control":  ("high", "block_ip", ["block_ip", "isolate_host"]),
    "initial-access":       ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "stealth":              ("med", "create_ticket", ["create_ticket", "isolate_host"]),
    "defense-evasion":      ("med", "create_ticket", ["create_ticket", "isolate_host"]),
    "defense-impairment":   ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "discovery":            ("low", "create_ticket", ["create_ticket"]),
}
FALLBACK = ("med", "create_ticket", ["create_ticket"])

HOSTS = [f"WS-{i:03d}" for i in range(1, 40)] + [f"SRV-{i:02d}" for i in range(1, 10)]
USERS = ["jdoe", "asmith", "mlopez", "kchen", "rbrown", "tnguyen", "pmartin", "lfischer"]


def h(s, mod):
    return int(hashlib.sha256(s.encode()).hexdigest(), 16) % mod


def technique_tactics():
    out = {}
    for o in json.load(open(STIX, encoding="utf-8"))["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        if tid and phases:
            out[tid] = {"name": o["name"], "tactics": phases}
    return out


def pick_attack(rows, tmap):
    by_tactic = defaultdict(lambda: defaultdict(list))
    for r in rows:
        t = tmap.get(r["mitre_technique"])
        if r["verdict"] != "true_positive" or not t or not r["event_filter"].startswith("event_ids"):
            continue
        if r["group"].split("/")[-1] in EXCLUDE_FILES:
            continue
        by_tactic[t["tactics"][0]][r["mitre_technique"]].append(r)
    rng = random.Random(SEED)
    for tech in by_tactic.values():
        for lst in tech.values():
            rng.shuffle(lst)
    chosen, used_groups = [], set()
    queues = {t: sorted(d) for t, d in by_tactic.items()}
    while len(chosen) < N_ATTACK and any(queues.values()):
        for t in sorted(queues):
            while queues[t] and len(chosen) < N_ATTACK:
                tech = queues[t].pop(0)
                cand = [r for r in by_tactic[t][tech] if r["group"] not in used_groups]
                if cand:
                    chosen.append(cand[0]); used_groups.add(cand[0]["group"])
                    if len(cand) > 1:
                        queues[t].append(tech)      # allow a 2nd alert from this technique later
                    break
    if len(chosen) < N_ATTACK:
        print(f"WARNING: only {len(chosen)} attack alerts available")
    return chosen


def pick_benign(rows):
    order = ["1", "3", "10", "22", "13", "11", "7", "12", "17", "26", "2", "5", "15"]
    by_eid = defaultdict(list)
    rng = random.Random(SEED)
    for r in rows:
        by_eid[re.match(r"EventID=(\d+)", r["raw_log"]).group(1)].append(r)
    for lst in by_eid.values():
        rng.shuffle(lst)
    chosen, per_group = [], Counter()
    while len(chosen) < N_BENIGN and any(by_eid.values()):
        for eid in order:
            while by_eid[eid]:
                r = by_eid[eid].pop()
                if per_group[r["group"]] < 2:
                    chosen.append(r); per_group[r["group"]] += 1
                    break
            if len(chosen) == N_BENIGN:
                break
    return chosen


def normalize(r, new_id):
    """Same host/user/date style for both classes, so these columns cannot give the answer away."""
    key = r["group"]
    host, user = HOSTS[h(key, len(HOSTS))], USERS[h(key + "u", len(USERS))]
    raw = r["raw_log"]
    old_user = r.get("user")
    if old_user and old_user.upper() not in ("-",) and "NT AUTHORITY" not in old_user.upper():
        bare = old_user.split("\\")[-1]
        raw = raw.replace(old_user, f"CORP\\{user}")
        raw = re.sub(re.escape(bare), user, raw, flags=re.I) if len(bare) > 2 else raw
        new_user = f"CORP\\{user}"
    else:
        new_user = old_user
    for oh in {r.get("host")} - {None, ""}:
        raw = re.sub(re.escape(oh), host, raw, flags=re.I)
    d, hh, mm = 1 + h(r["id"], 28), h(r["id"] + "h", 24), h(r["id"] + "m", 60)
    return dict(r, id=new_id, raw_log=raw, host=host, user=new_user,
                timestamp=f"2026-03-{d:02d}T{hh:02d}:{mm:02d}:00Z")


def main():
    attack = [json.loads(l) for l in open(ATTACK, encoding="utf-8")]
    benign = [json.loads(l) for l in open(BENIGN, encoding="utf-8")]
    tmap = technique_tactics()
    chosen = pick_attack(attack, tmap) + pick_benign(benign)
    random.Random(SEED).shuffle(chosen)

    rows, fallback = [], Counter()
    for i, r in enumerate(chosen, 1):
        n = normalize(r, f"L1-{i:04d}")
        if r["verdict"] == "true_positive":
            t = tmap[r["mitre_technique"]]
            tactic = t["tactics"][0]
            if tactic not in POLICY_V0:
                fallback[tactic] += 1
            sev, act, acc = POLICY_V0.get(tactic, FALLBACK)
            extra = {"tactic": tactic, "explanation_keypoints": [t["name"], f"tactic: {tactic}"]}
        else:
            sev, act, acc = "low", "no_action", ["no_action"]
            extra = {"tactic": None, "explanation_keypoints": ["routine application / OS activity"]}
        rows.append({
            "id": n["id"], "source": n["source"], "raw_log": n["raw_log"], "host": n["host"],
            "user": n["user"], "ip": n["ip"], "timestamp": n["timestamp"],
            "verdict": r["verdict"], "mitre_technique": r["mitre_technique"], "tactic": extra["tactic"],
            "severity": sev, "recommended_action": act, "acceptable_actions": acc,
            "explanation_keypoints": extra["explanation_keypoints"], "sigma_rule": None,
            "group": r["group"], "label_source": r["label_source"],
            "policy_version": POLICY_VERSION, "needs_review": True})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    leak = [r["id"] for r in rows if r["mitre_technique"] and r["mitre_technique"] in r["raw_log"]]
    print(f"written {len(rows)} -> {OUT}")
    print("verdict:", dict(Counter(r["verdict"] for r in rows)))
    print("tactics:", dict(Counter(r["tactic"] for r in rows if r["tactic"])))
    print("techniques:", len({r['mitre_technique'] for r in rows if r['mitre_technique']}))
    print("severity:", dict(Counter(r["severity"] for r in rows)))
    print("action:", dict(Counter(r["recommended_action"] for r in rows)))
    print("distinct groups:", len({r["group"] for r in rows}), "| tactics using fallback policy:", dict(fallback))
    print("technique ID visible in raw_log (must be empty):", leak)


if __name__ == "__main__":
    main()
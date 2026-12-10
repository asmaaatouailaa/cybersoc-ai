"""First 50-alert batch for Lina's harness: 30 attack + 20 benign, following labeling guide v1.

Inputs : data/interim/alerts_attack_candidates.jsonl   (build_alerts.py)
         data/interim/alerts_benign_candidates.jsonl   (prepare_capture.py)
         data/raw/enterprise-attack.json               (technique -> tactic)
Output : data/eval/soc_alerts_batch1_50.jsonl

Verdict and technique come from sources (EVTX sheet / own capture).
Severity and actions come from a tactic-level default that approximates guide v1; a human
must confirm each row (needs_review=true, labeler="script").
"""
import ipaddress, json, random, hashlib, re
from collections import Counter, defaultdict
from pathlib import Path

ATTACK = Path("data/interim/alerts_attack_candidates.jsonl")
BENIGN = Path("data/interim/alerts_benign_candidates.jsonl")
STIX = Path("data/raw/enterprise-attack.json")
OUT = Path("data/eval/soc_alerts_batch1_50.jsonl")
N_ATTACK, N_BENIGN, SEED = 30, 20, 42
POLICY_VERSION = "guide-v1-tactic-default"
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

# tactic -> (severity, primary action, acceptable actions). Guide v1 s3: critical = credential theft /
# lateral movement; high = confirmed malicious behaviour; medium = suspicious, limited impact.
POLICY = {
    "credential-access":    ("critical", "isolate_host", ["isolate_host", "reset_password_ticket", "create_ticket"]),
    "lateral-movement":     ("critical", "isolate_host", ["isolate_host", "disable_user", "create_ticket"]),
    "privilege-escalation": ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "persistence":          ("high", "quarantine_file", ["quarantine_file", "create_ticket", "isolate_host"]),
    "execution":            ("high", "isolate_host", ["isolate_host", "quarantine_file", "create_ticket"]),
    "command-and-control":  ("high", "block_ip", ["block_ip", "isolate_host", "create_ticket"]),
    "initial-access":       ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "defense-impairment":   ("high", "isolate_host", ["isolate_host", "create_ticket"]),
    "stealth":              ("medium", "create_ticket", ["create_ticket", "isolate_host"]),
    "defense-evasion":      ("medium", "create_ticket", ["create_ticket", "isolate_host"]),
    "discovery":            ("medium", "create_ticket", ["create_ticket"]),
}
FALLBACK = ("medium", "create_ticket", ["create_ticket"])
ADMIN_ACCOUNTS = {"administrator", "admin"}          # guide s4: prefer create_ticket for admin accounts

EVENT_NAMES = {"1": "process creation", "2": "file creation time changed", "3": "network connection",
               "5": "process terminated", "6": "driver loaded", "7": "image (DLL) loaded",
               "8": "remote thread created", "10": "process access", "11": "file created",
               "12": "registry key created/deleted", "13": "registry value set", "15": "file stream created",
               "17": "pipe created", "18": "pipe connected", "22": "DNS query", "26": "file delete logged"}
KEY_LABELS = [("Image", "process"), ("SourceImage", "source process"), ("TargetImage", "target process"),
              ("TargetObject", "registry target"), ("TargetFilename", "file"), ("ImageLoaded", "loaded module"),
              ("CommandLine", "command line"), ("QueryName", "DNS query"), ("PipeName", "pipe")]
GIVEAWAYS = ["atomic", "apt29", "apt28", "redteam", "red-team", "caldera", "evil", "payload", "mimikatz",
             "meterpreter", "dumpert", "exploit", "attack", "hack", "backdoor", "pentest"]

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
        if any(w in r["raw_log"].lower() for w in GIVEAWAYS):     # guide s6: no scenario-revealing names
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
    if old_user and old_user.strip() != "-" and "NT AUTHORITY" not in old_user.upper():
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


def keypoints(raw):
    """2-4 facts read straight from the log (guide s5: facts, never suppositions)."""
    pts = []
    m = re.match(r"EventID=(\d+)", raw)
    if m and m.group(1) in EVENT_NAMES:
        pts.append(f"Sysmon event {m.group(1)}: {EVENT_NAMES[m.group(1)]}")
    for key, label in KEY_LABELS:
        m = re.search(rf"\b{key}=(.+?)(?= [A-Z][A-Za-z0-9]*=|$)", raw)
        if m:
            pts.append(f"{label}: {m.group(1)[:90]}")
        if len(pts) == 4:
            break
    return pts


def has_real_user(u):
    return bool(u) and u.strip() != "-" and "NT AUTHORITY" not in u.upper() and u.upper() != "NONE"


def has_external_ip(ip):
    try:
        return ipaddress.ip_address((ip or "").strip()).is_global
    except ValueError:
        return False


def feasible(action, host, user, ip, raw):
    """Guide s4, third column: the action must target something that is in the alert."""
    if action == "isolate_host":
        return bool(host)
    if action in ("disable_user", "reset_password_ticket"):
        return has_real_user(user)
    if action == "block_ip":
        return has_external_ip(ip)
    if action == "quarantine_file":
        return bool(re.search(r"[A-Za-z]:\\[^ ]+\.[A-Za-z0-9]{2,4}", raw))
    return True


def decide_action(primary, acceptable, host, user, ip, raw, admin_like):
    if admin_like:
        return "create_ticket", ["create_ticket"]
    ok = [a for a in acceptable if feasible(a, host, user, ip, raw)]
    if not ok:
        return "create_ticket", ["create_ticket"]
    return (primary if primary in ok else ok[0]), ok[:3]


def main():
    attack = [json.loads(l) for l in open(ATTACK, encoding="utf-8")]
    benign = [json.loads(l) for l in open(BENIGN, encoding="utf-8")]
    tmap = technique_tactics()
    chosen = pick_attack(attack, tmap) + pick_benign(benign)
    random.Random(SEED).shuffle(chosen)

    rows, fallback = [], Counter()
    for i, r in enumerate(chosen, 1):
        n = normalize(r, f"L1-{i:04d}")
        old_user = (r.get("user") or "").split("\\")[-1].lower()
        if r["verdict"] == "true_positive":
            t = tmap[r["mitre_technique"]]
            tactic = t["tactics"][0]
            if tactic not in POLICY:
                fallback[tactic] += 1
            sev, prim, acc = POLICY.get(tactic, FALLBACK)
            act, acc = decide_action(prim, acc, n["host"], n["user"], n["ip"], n["raw_log"],
                                     old_user in ADMIN_ACCOUNTS)
            technique, origin = r["mitre_technique"], "public_dataset"
        else:
            tactic, technique, origin = None, "NONE", "own_capture"
            sev, act, acc = "low", "no_action", ["no_action"]
        rows.append({
            "id": n["id"], "source": n["source"], "raw_log": n["raw_log"], "host": n["host"],
            "user": n["user"] or "NONE", "ip": n["ip"] or "NONE", "timestamp": n["timestamp"],
            "verdict": r["verdict"], "mitre_technique": technique, "tactic": tactic,
            "severity": sev, "recommended_action": act, "acceptable_actions": acc,
            "explanation_keypoints": keypoints(n["raw_log"]), "sigma_rule": None,
            "group_id": r["group"], "origin": origin, "labeler": "script",
            "label_source": r["label_source"], "policy_version": POLICY_VERSION, "needs_review": True})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    leak = [r["id"] for r in rows if r["mitre_technique"] != "NONE" and r["mitre_technique"] in r["raw_log"]]
    bad_action = [r["id"] for r in rows if r["recommended_action"] not in r["acceptable_actions"]
                  or (r["verdict"] == "true_positive") == (r["recommended_action"] == "no_action")]
    giveaway = {r["id"]: [w for w in GIVEAWAYS if w in r["raw_log"].lower()] for r in rows}
    giveaway = {k: v for k, v in giveaway.items() if v}
    print(f"written {len(rows)} -> {OUT}")
    print("verdict:", dict(Counter(r["verdict"] for r in rows)))
    print("tactics:", dict(Counter(r["tactic"] for r in rows if r["tactic"])))
    print("techniques:", len({r['mitre_technique'] for r in rows if r['mitre_technique'] != 'NONE'}))
    print("severity:", dict(Counter(r["severity"] for r in rows)))
    print("action:", dict(Counter(r["recommended_action"] for r in rows)))
    print("distinct groups:", len({r["group_id"] for r in rows}), "| tactics using fallback policy:", dict(fallback))
    print("technique ID visible in raw_log (must be empty):", leak)
    print("action/verdict rule violations (must be empty):", bad_action)
    print(f"rows whose raw_log has scenario-revealing words (guide s6, review): {len(giveaway)}")
    for k, v in giveaway.items():
        print("  ", k, v)


if __name__ == "__main__":
    main()
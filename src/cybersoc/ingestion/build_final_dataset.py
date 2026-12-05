"""Final dataset: attack + false-positive + benign pools -> data/eval/soc_alerts_labeled.jsonl

Inputs : data/interim/alerts_attack_sigma.jsonl, alerts_fp_sigma.jsonl, alerts_benign_candidates.jsonl
Outputs: data/eval/soc_alerts_labeled.jsonl   (the dataset)
         data/eval/soc_alerts_blind40.jsonl   (40 alerts WITHOUT labels, for the blind test)
         data/eval/soc_alerts_labeled.manifest.json  (counts + SHA-256 of the dataset)
Steps  : select (balanced, capped) -> strip Windows build strings -> harmonise Sysmon fields that exist in
         only one class -> split by group 70/15/15 per class -> shuffle + new ids -> validate against guide v1.
"""
import argparse, hashlib, json, random, re, sys
from collections import Counter, defaultdict
from pathlib import Path

from build_batch1 import ADMIN_ACCOUNTS, GIVEAWAYS, HOSTS, keypoints, normalize
from build_attack_alerts_sigma import LEVELS

ATTACK = Path("data/interim/alerts_attack_sigma.jsonl")
FP = Path("data/interim/alerts_fp_sigma.jsonl")
BENIGN = Path("data/interim/alerts_benign_candidates.jsonl")
OUT = Path("data/eval/soc_alerts_labeled.jsonl")
BLIND = Path("data/eval/soc_alerts_blind40.jsonl")
BATCH1 = Path("data/eval/soc_alerts_batch1_50.jsonl")
MANIFEST = Path("data/eval/soc_alerts_labeled.manifest.json")
SEED = 42
ACTIONS = {"block_ip", "isolate_host", "disable_user", "reset_password_ticket", "quarantine_file",
           "create_ticket", "no_action"}
CONF_RANK = {"high": 0, "medium": 1, "low": 2}


def read(p):
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def eid(r):
    m = re.match(r"EventID=(\d+)", r["raw_log"])
    return m.group(1) if m else "?"


# ---------- selection ----------
def select_attack(pool, n, rng, tech_cap=40, file_cap=8):
    """Phase 1: reliable rows (rule and sheet agree, or one clear source), round-robin over techniques.
    Phase 2: only if still short, low-confidence rows (rule and sheet disagree)."""
    sysmon = [r for r in pool if r["source"] == "sysmon"]
    print(f"attack pool: {len(pool)} alerts, {len(pool) - len(sysmon)} dropped because they are not Sysmon events "
          "(your own captures are Sysmon-only: a Security-log event would give the class away)")
    ok = [r for r in sysmon if not r["giveaway_words"]]
    for r in ok:
        r["label_confidence"] = {"agree": "high", "sheet_only": "medium", "rule_only": "medium"}.get(r["label_status"], "low")
    rng.shuffle(ok)
    ok.sort(key=lambda r: CONF_RANK[r["label_confidence"]])
    print("attack pool after scenario-word filter:", dict(Counter(r["label_confidence"] for r in ok)))
    chosen, per_file, per_tech = [], Counter(), Counter()
    for phase in (("high", "medium"), ("low",)):
        by_tech = defaultdict(list)
        for r in ok:
            if r["label_confidence"] in phase:
                by_tech[r["mitre_technique"]].append(r)
        progress = True
        while len(chosen) < n and progress:
            progress = False
            for t in sorted(by_tech, key=lambda t: (per_tech[t], t)):
                while by_tech[t]:
                    r = by_tech[t].pop(0)
                    if per_file[r["group_id"]] < file_cap and per_tech[t] < tech_cap:
                        chosen.append(r); per_file[r["group_id"]] += 1; per_tech[t] += 1; progress = True
                        break
                if len(chosen) == n:
                    break
    return chosen


def select_matched(pool, n, share, group_cap, rng):
    """Pick n rows, matching the attack class's Sysmon event-id mix where the pool allows it."""
    pool = pool[:]
    rng.shuffle(pool)
    chosen, per_group, taken = [], Counter(), set()
    for e, s in sorted(share.items(), key=lambda x: -x[1]):
        quota = round(n * s)
        for r in pool:
            if quota <= 0:
                break
            if id(r) not in taken and eid(r) == e and per_group[r["group_id"]] < group_cap:
                chosen.append(r); taken.add(id(r)); per_group[r["group_id"]] += 1; quota -= 1
    for r in pool:                                        # fill what the quotas could not
        if len(chosen) >= n:
            break
        if id(r) not in taken and per_group[r["group_id"]] < group_cap:
            chosen.append(r); taken.add(id(r)); per_group[r["group_id"]] += 1
    return chosen[:n]


# ---------- keypoints (guide s5: 2-4 facts read from the log) ----------
WIN_EVENTS = {"4624": "successful logon", "4625": "failed logon", "4648": "logon with explicit credentials",
              "4661": "handle to an object requested", "4662": "operation on an object", "4663": "object access attempt",
              "4672": "special privileges assigned", "4688": "process creation", "4697": "service installed",
              "4698": "scheduled task created", "4720": "user account created", "4732": "member added to a group",
              "4768": "Kerberos ticket requested", "4769": "Kerberos service ticket requested",
              "4776": "NTLM credential validation", "5140": "network share accessed", "5145": "share object access check",
              "7045": "service installed", "1102": "audit log cleared", "4103": "PowerShell pipeline execution",
              "4104": "PowerShell script block"}
SKIP = {"Provider", "ProcessId", "ThreadId", "SourceThreadId", "LogonId", "SubjectLogonId", "TargetLogonId",
        "EventID", "Version", "Opcode", "Task", "Level", "Keywords", "SourceProcessId", "TargetProcessId"}


def make_keypoints(r):
    pts = keypoints(r["raw_log"])
    if len(pts) >= 2:
        return pts
    m = re.match(r"EventID=(\d+)", r["raw_log"])
    pts = []
    if m:
        name = WIN_EVENTS.get(m.group(1))
        pts.append(f"Windows event {m.group(1)}" + (f": {name}" if name else ""))
    for k, v in re.findall(r"(?:^| )([A-Z][A-Za-z0-9]*)=(.+?)(?= [A-Z][A-Za-z0-9]*=|$)", r["raw_log"]):
        if k not in SKIP and v.strip() not in ("", "-", "NONE", "0x0"):
            pts.append(f"{k}: {v.strip()[:90]}")
        if len(pts) == 4:
            break
    return pts


# ---------- cleaning ----------
def strip_versions(raw):
    raw = re.sub(r"\s*\(WinBuild\.[\d.]+\)", "", raw)
    raw = re.sub(r"\b10\.0\.\d{5}\.\d+\b", "10.0.X.X", raw)
    raw = re.sub(r"\b6\.[123]\.\d{4}\.\d+\b", "10.0.X.X", raw)
    raw = re.sub(r"\b([\w-]+)(?:\.[\w-]+)*\.(?:local|lab|corp)\b", r"\1", raw, flags=re.I)  # host.lab.local -> host
    raw = re.sub(r"\b(?:2019|2020|2021)\b", "2026", raw)                                       # lab-era years
    return raw


PRIV_IP = re.compile(r"(?:\b(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)")
TASKS = ["BackupJob", "UpdateCheck", "SyncTask", "DiskCleanup", "ReportGen", "LogRotate", "AvScan", "InventoryRun"]
TOOL_NAMES = [(r"UACMe", "Util"), (r"UACBypass", "Util"), (r"Hazardous Environments", "Example Vendor"),
              (r"WinPwnage(?:-master)*", "tools"), (r"invoke-pipeshell(?:-master)*", "tools"),
              (r"AndrewSpecial", "tool"), (r"za3bollo", "tool"), (r"SCTPersistence", "script"), (r"3gstudent", "user")]
EXTRA_GIVEAWAYS = ["uacme", "uacbypass", "winpwnage", "sctpersistence", "pipeshell", "andrewspecial",
                   "za3bollo", "3gstudent", "hazardous environments"]
LAB_USERS_KEEP = {"public", "default", "all users", "default user", "administrator"}
HARNESS = re.compile(r"(?<!Parent)CommandLine=[^=]*capture\.ps1")     # the capture script itself, not a real event


def priv_ip(m, cache={}):
    ip = m.group(0)
    if ip not in cache:
        h = int(hashlib.sha256(ip.encode()).hexdigest(), 16)
        cache[ip] = f"10.0.{h % 8 + 1}.{(h // 8) % 240 + 10}"
    return cache[ip]


SYSMON_KEYS = """RuleName EventType UtcTime ProcessGuid ProcessGUID ProcessId Image FileVersion Description Product Company
OriginalFileName CommandLine CurrentDirectory User LogonGuid LogonId TerminalSessionId IntegrityLevel Hashes
ParentProcessGuid ParentProcessGUID ParentProcessId ParentImage ParentCommandLine ParentUser TargetObject Details NewName
TargetFilename CreationUtcTime PreviousCreationUtcTime Protocol Initiated SourceIsIpv6 SourceIp SourceHostname SourcePort
SourcePortName DestinationIsIpv6 DestinationIp DestinationHostname DestinationPort DestinationPortName ImageLoaded Signed
Signature SignatureStatus SourceProcessGuid SourceProcessGUID SourceProcessId SourceThreadId SourceImage SourceUser
TargetProcessGuid TargetProcessGUID TargetProcessId TargetImage TargetUser GrantedAccess CallTrace NewThreadId StartAddress
StartModule StartFunction PipeName Operation EventNamespace Name Query Type Consumer Filter Destination QueryName
QueryStatus QueryResults Contents Hash Archived IsExecutable State Version SchemaVersion Configuration ConfigurationFileHash
Device Binary""".split()
KEY_SPLIT = re.compile(r"(?: |^)(?=(?:%s)=)" % "|".join(sorted(SYSMON_KEYS, key=len, reverse=True)))


def reorder(raw):
    """Same field order for every row: the order depends on the Sysmon version / tool that wrote the log."""
    parts = [x for x in KEY_SPLIT.split(raw) if x]
    if not parts:
        return raw
    head, kv = (parts[0], parts[1:]) if not KEY_SPLIT.match(" " + parts[0]) else ("", parts)
    return " ".join(([head] if head else []) + sorted(kv, key=lambda x: x.split("=", 1)[0]))


def rand_guid(rng):
    h = "".join(rng.choice("0123456789abcdef") for _ in range(32))
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def clean_text(raw, user_bare, rng):
    """Make every trace of 'where this log came from' identical for all classes."""
    raw = re.sub(r"\s+", " ", raw)
    raw = re.sub(r"[^\x20-\x7e\u00ae\u00a9\u2122\u00b5]", "", raw)                       # stray odd characters
    raw = re.sub(r" -ExecutionPolicy Bypass -File C:\\soc\\capture\.ps1 -Name \S+ -Kind \S+", "", raw, flags=re.I)
    raw = re.sub(r"\s\((?:win\w+|winblue\w*)_\w+\.\d{6}-\d{4}\)", "", raw, flags=re.I)  # (win7_rtm.090713-1255)
    raw = re.sub(r"S-1-5-21-\d+-\d+-\d+", "S-1-5-21-1000000001-1000000002-1000000003", raw)
    raw = re.sub(r"DC=example,\s?DC=corp", "DC=corp,DC=local", raw, flags=re.I)
    raw = re.sub(r"\bEXAMPLE\b", "CORP", raw, flags=re.I)
    raw = re.sub(r"(?i)(c:\\users\\)([^\\\s]+)",
                 lambda m: m.group(1) + (m.group(2) if m.group(2).lower() in LAB_USERS_KEEP else user_bare), raw)
    raw = PRIV_IP.sub(priv_ip, raw)
    raw = re.sub(r"(?<==)\?(?=\s|$)", "-", raw)                                                   # '?' (old Sysmon) -> '-'
    raw = re.sub(r"(\w*[Gg][Uu][Ii][Dd])=\{[0-9a-fA-F-]{36}\}", lambda m: f"{m.group(1)}={{{rand_guid(rng)}}}", raw)
    raw = re.sub(r"Hashes=(\S+)", lambda m: "Hashes=MD5=" + re.search(r"MD5=([0-9A-Fa-f]{32})", m.group(1)).group(1)
                 if re.search(r"MD5=[0-9A-Fa-f]{32}", m.group(1)) else "Hashes=-", raw)             # hash algorithms differ per Sysmon config
    raw = re.sub(r"(\w*ProcessId)=\d+", lambda m: f"{m.group(1)}={rng.randrange(1000, 30000)}", raw)   # PIDs repeat inside one capture
    raw = re.sub(r"(S-1-5-21-1000000001-1000000002-1000000003)-\d{4,}", r"\1-1001", raw)              # RID of the lab user vs yours
    task = rng.choice(TASKS)
    raw = re.sub(r"\btask01\b", task, raw)
    for pat, rep in TOOL_NAMES:
        raw = re.sub(pat, rep, raw, flags=re.I)
    raw = re.sub(r"(\w*LogonId)=0x[0-9a-fA-F]+", lambda m: f"{m.group(1)}=0x{rng.randrange(0x10000, 0xfffff):x}", raw)
    return reorder(raw.strip())


def keys_of(raw):
    return re.findall(r"(?:^| )([A-Z][A-Za-z0-9]*)=", raw)


def drop_key(raw, k):
    return re.sub(rf" {k}=.*?(?= [A-Z][A-Za-z0-9]*=|$)", "", raw)


def harmonise(rows):
    """Drop a Sysmon field when it exists in >=80% of one class and <=35% of the other, per event id."""
    dropped = Counter()
    for e in {eid(r) for r in rows}:
        a = [r for r in rows if eid(r) == e and r["verdict"] == "true_positive"]
        b = [r for r in rows if eid(r) == e and r["verdict"] != "true_positive"]
        if len(a) < 10 or len(b) < 10:
            continue
        ka = Counter(k for r in a for k in set(keys_of(r["raw_log"])))
        kb = Counter(k for r in b for k in set(keys_of(r["raw_log"])))
        for k in set(ka) | set(kb):
            ra, rb = ka[k] / len(a), kb[k] / len(b)
            if (ra >= .8 and rb <= .35) or (rb >= .8 and ra <= .35):
                dropped[(e, k)] += 1
                for r in a + b:
                    r["raw_log"] = drop_key(r["raw_log"], k)
    return dropped


# ---------- split ----------
def assign_splits(rows, ratios=(("train", .70), ("val", .15), ("test", .15))):
    rng = random.Random(SEED)
    for verdict in {r["verdict"] for r in rows}:
        sub = [r for r in rows if r["verdict"] == verdict]
        groups = defaultdict(list)
        for r in sub:
            groups[r["group_id"]].append(r)
        order = list(groups)
        rng.shuffle(order)
        order.sort(key=lambda g: -len(groups[g]))
        got = Counter()
        for g in order:
            name = max(ratios, key=lambda x: x[1] * len(sub) - got[x[0]])[0]
            for r in groups[g]:
                r["split"] = name
            got[name] += len(groups[g])


# ---------- validation (guide v1) ----------
def validate(rows):
    err, warn = [], []
    ids = Counter(r["id"] for r in rows)
    if any(v > 1 for v in ids.values()):
        err.append("duplicate ids")
    tid = re.compile(r"T\d{4}(\.\d{3})?$")
    for r in rows:
        i, v = r["id"], r["verdict"]
        if v not in ("true_positive", "false_positive", "benign"):
            err.append(f"{i}: verdict {v}")
        if (v == "true_positive") != bool(tid.match(r["mitre_technique"])):
            err.append(f"{i}: technique {r['mitre_technique']} does not fit verdict {v}")
        if r["severity"] not in LEVELS:
            err.append(f"{i}: severity {r['severity']}")
        if v != "true_positive" and r["severity"] != "low":
            err.append(f"{i}: non-attack must be low")
        if r["recommended_action"] not in ACTIONS or not set(r["acceptable_actions"]) <= ACTIONS:
            err.append(f"{i}: action outside the closed list")
        if not 1 <= len(r["acceptable_actions"]) <= 3 or r["recommended_action"] not in r["acceptable_actions"]:
            err.append(f"{i}: acceptable_actions")
        if v != "true_positive" and r["recommended_action"] != "no_action":
            err.append(f"{i}: non-attack must be no_action")
        if not 2 <= len(r["explanation_keypoints"]) <= 4:
            warn.append(f"{i}: {len(r['explanation_keypoints'])} keypoints")
        if re.search(r"\b\d{1,3}(?:\.\d{1,3}){4,}\b", r["raw_log"]):
            err.append(f"{i}: malformed IP address in the log")
        low = (r["raw_log"] + r["host"] + str(r["user"])).lower()
        if re.search(r"\bt\d{4}(\.\d{3})?\b|attack\.|sigma|chainsaw", low):
            err.append(f"{i}: rule/technique text inside the log")
        if v == "true_positive" and r.get("sigma_rule") and r["sigma_rule"].lower() in low:
            err.append(f"{i}: rule name inside the log")
        w = [x for x in GIVEAWAYS + EXTRA_GIVEAWAYS if x in low]
        if w:
            err.append(f"{i}: scenario word {w}")
    # splits must not share a group
    where = defaultdict(set)
    for r in rows:
        where[r["group_id"]].add(r["split"])
    bad = [g for g, s in where.items() if len(s) > 1]
    if bad:
        err.append(f"groups in several splits: {bad[:3]}")
    # residual class-specific text (warnings: a human decides)
    for name, rx in [("year<=2021", r"\b20(?:19|20|21)\b"), ("FQDN", r"\b[\w-]+\.(?:local|lab|corp)\b"),
                     ("old build", r"\b10\.0\.\d{5}"), ("WinBuild", r"WinBuild")]:
        c = Counter(r["verdict"] == "true_positive" for r in rows if re.search(rx, r["raw_log"], re.I))
        if c:
            ex = [m.group(0) for r in rows for m in [re.search(r".{0,25}" + rx + r".{0,25}", r["raw_log"], re.I)] if m][:3]
            warn.append(f"examples {name}: {ex}")
            warn.append(f"{name}: in {c[True]} attack rows and {c[False]} non-attack rows (a big gap = shortcut)")
    return err, warn


def leak_scan(rows, min_n=8, purity=0.97):
    """Words/metadata that occur in >= min_n rows and almost only in one class (information for a human)."""
    cnt = {True: Counter(), False: Counter()}
    for r in rows:
        toks = set(re.findall(r"[a-z0-9_.$-]{4,40}", r["raw_log"].lower()))
        toks |= {f"META:user_none={r['user'] == 'NONE'}", f"META:date={r['timestamp'][:10]}",
                 f"META:host={r['host']}", f"META:ip_none={r['ip'] == 'NONE'}"}
        cnt[r["verdict"] == "true_positive"].update(toks)
    out = {True: [], False: []}
    for t in set(cnt[True]) | set(cnt[False]):
        a, b = cnt[True][t], cnt[False][t]
        if a + b >= min_n and max(a, b) / (a + b) >= purity and not re.fullmatch(r"[0-9a-f]{16,}", t):
            out[a > b].append((a + b, t))
    return {("attack only" if k else "non-attack only"): [t for _, t in sorted(v, reverse=True)[:18]] for k, v in out.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tp", type=int, default=240)
    ap.add_argument("--fp", type=int, default=80)
    ap.add_argument("--benign", type=int, default=80)
    a = ap.parse_args()
    rng = random.Random(SEED)

    tp = select_attack(read(ATTACK), a.tp, rng)
    share = {e: c / len(tp) for e, c in Counter(eid(r) for r in tp).items()}
    allowed = {e for e, c in Counter(eid(r) for r in tp).items() if c >= 3}   # no event type that only non-attacks have
    fp_pool = [r for r in read(FP) if eid(r) in allowed and not HARNESS.search(r["raw_log"])]
    fp = select_matched(fp_pool, a.fp, share, 12, rng)
    ben_pool = read(BENIGN)
    for i, r in enumerate(ben_pool):
        r["group_id"] = r["group"]
        r["id"] = f"b{i}"
    ben_pool = [normalize(r, r["id"]) for r in ben_pool]
    ben = select_matched([r for r in ben_pool if eid(r) in allowed and not HARNESS.search(r["raw_log"])], a.benign, share, 8, rng)
    print(f"event types kept for non-attack rows: {sorted(allowed, key=int)} | false_positive {len(fp)}/{a.fp}, benign {len(ben)}/{a.benign}")

    rows = []
    for r in tp:
        rows.append(dict(r, sheet_technique=r["sheet_technique"], origin="public_dataset"))
    for r in fp:
        rows.append(dict(r, label_confidence="medium", label_status="own_capture", sheet_technique=[],
                         sigma_technique=[]))
    for r in ben:
        rows.append({"id": "", "source": r["source"], "raw_log": r["raw_log"], "host": r["host"],
                     "user": r["user"] or "NONE", "ip": r["ip"] or "NONE", "timestamp": r["timestamp"],
                     "verdict": "benign", "mitre_technique": "NONE", "tactic": "NONE", "severity": "low",
                     "recommended_action": "no_action", "acceptable_actions": ["no_action"],
                     "explanation_keypoints": [], "sigma_rule": None, "sigma_level": None,
                     "sigma_technique": [], "sheet_technique": [], "group_id": r["group_id"],
                     "origin": "own_capture", "labeler": "script", "label_source": "own_capture:benign",
                     "label_confidence": "medium", "label_status": "own_capture",
                     "policy_version": "guide-v1-benign-default", "needs_review": True, "giveaway_words": []})

    for r in rows:
        bare = (r["user"] or "NONE").split("\\")[-1]
        bare = bare if bare not in ("NONE", "SYSTEM") else "jdoe"
        r["raw_log"] = clean_text(strip_versions(r["raw_log"]), bare, rng)
        if r["ip"] not in (None, "NONE"):
            r["ip"] = PRIV_IP.sub(priv_ip, r["ip"])
    for r in rows:
        new = rng.choice(HOSTS)
        if r["host"] and r["host"] != "NONE":
            r["raw_log"] = r["raw_log"].replace(r["host"], new)
        r["host"] = new
    dropped = harmonise(rows)
    for r in rows:                      # the user column must be empty exactly when the log has no user field
        if not re.search(r"\b(?:User|SourceUser|TargetUser|ParentUser|SubjectUserName|TargetUserName)=", r["raw_log"]):
            r["user"] = "NONE"
    for r in rows:
        r["explanation_keypoints"] = make_keypoints(r)
        r["needs_review"] = r["label_confidence"] != "high"
        r.pop("giveaway_words", None)
    assign_splits(rows)
    rng.shuffle(rows)
    for i, r in enumerate(rows, 1):
        r["id"] = f"CS-{i:04d}"
        r["timestamp"] = f"2026-03-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:00Z"

    err, warn = validate(rows)
    print(f"selected: attack {len(tp)} | false_positive {len(fp)} | benign {len(ben)} | total {len(rows)}")
    print("split x verdict:", {s: dict(Counter(r["verdict"] for r in rows if r["split"] == s)) for s in ("train", "val", "test")})
    print("techniques:", len({r["mitre_technique"] for r in tp}), "| recordings:", len({r["group_id"] for r in tp}),
          "| attack groups/FP groups/benign groups:", len({r["group_id"] for r in tp}), len({r["group_id"] for r in fp}), len({r["group_id"] for r in ben}))
    print("label confidence (attack):", dict(Counter(r["label_confidence"] for r in tp)))
    print("severity:", dict(Counter(r["severity"] for r in rows)), "| action:", dict(Counter(r["recommended_action"] for r in rows)))
    print("event-id mix  attack:", dict(Counter(eid(r) for r in rows if r["verdict"] == "true_positive").most_common(6)))
    print("event-id mix  other :", dict(Counter(eid(r) for r in rows if r["verdict"] != "true_positive").most_common(6)))
    print("fields dropped (one-class-only):", sorted(dropped) or "none")
    print("WARNINGS:", *warn[:12], sep="\n  ") if warn else print("WARNINGS: none")
    print("words/metadata found almost only in one class (a person must judge, real attack tools are normal here):")
    for k, v in leak_scan(rows).items():
        print(f"  {k}: {v}")
    if err:
        print("ERRORS:", *err[:20], sep="\n  ")
        print(f"({len(err)} errors, nothing written)")
        sys.exit(1)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        for r in sorted(rows, key=lambda r: r["id"]):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    seen = {json.loads(l)["raw_log"] for l in open(BATCH1, encoding="utf-8")} if BATCH1.exists() else set()
    cand = [r for r in rows if r["raw_log"] not in seen]
    rb = random.Random(7)
    pick = []
    for verdict, k in (("true_positive", 22), ("false_positive", 9), ("benign", 9)):
        pool = [r for r in cand if r["verdict"] == verdict and (verdict != "true_positive" or r["label_confidence"] != "low")]
        rb.shuffle(pool)
        pick += pool[:k]
    rb.shuffle(pick)
    with open(BLIND, "w", encoding="utf-8") as f:
        for r in pick:
            f.write(json.dumps({k: r[k] for k in ("id", "source", "raw_log", "host", "user", "ip", "timestamp")}) + "\n")
    sha = hashlib.sha256(OUT.read_bytes()).hexdigest()
    json.dump({"rows": len(rows), "sha256": sha, "seed": SEED, "blind_ids": [r["id"] for r in pick]},
              open(MANIFEST, "w"), indent=1)
    print(f"\nwritten {OUT} ({len(rows)} rows)\nblind test: {BLIND} ({len(pick)} rows, no labels)\nSHA-256: {sha}")


if __name__ == "__main__":
    main()
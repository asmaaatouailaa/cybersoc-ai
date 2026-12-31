"""Live demo feed: sends alerts from the dataset to the running web app, one every few seconds.

    python scripts/feed_alerts.py --split val --n 8 --every 10
    python scripts/feed_alerts.py --ids CS-0084 CS-0175 --every 5
    python scripts/feed_alerts.py --n 3 --investigate        # also starts the agent on each alert

Needs the backend running (default http://localhost:8000) and the admin account (admin1). Password: --password,
or DEMO_PASSWORD in the environment or in .env, or it is asked. Only the app's alert fields are sent. The labels
(verdict, technique, severity...) are NEVER sent: they stay in this terminal, shown to the presenter, so the
audience can compare the pipeline's answer with the truth.
"""
import argparse, getpass, ipaddress, json, os, random, re, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

EVENTS = {"1": "process creation", "3": "network connection", "7": "image loaded", "8": "remote thread created",
          "10": "process access", "11": "file created", "12": "registry object created or deleted",
          "13": "registry value set", "15": "file stream created", "17": "pipe created", "18": "pipe connected",
          "19": "WMI filter", "20": "WMI consumer", "21": "WMI binding", "22": "DNS query", "23": "file deleted"}
CAPS = {"source": 50, "host": 100, "user": 100, "process": 260, "command_line": 4000, "raw_log": 8000}


def load_rows(path, split):
    with open(path, encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]
    return [r for r in rows if r.get("split") == split]


def pick(rows, n, seed=42, ids=None):
    """ids given: those alerts, in that order. Otherwise about 60% attacks, 20% false positives, 20% benign."""
    if ids:
        by_id = {r["id"]: r for r in rows}
        return [by_id[i] for i in ids if i in by_id]
    rng = random.Random(seed)
    groups = {v: [r for r in rows if r.get("verdict") == v] for v in ("true_positive", "false_positive", "benign")}
    for g in groups.values():
        rng.shuffle(g)
    want_other = max(1, round(n * 0.2)) if n >= 3 else 0
    take = {"false_positive": want_other, "benign": want_other}
    take["true_positive"] = max(0, n - sum(take.values()))
    chosen = [r for v, k in take.items() for r in groups[v][:k]]
    rng.shuffle(chosen)
    return chosen[:n]


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def to_payload(row, now=None):
    """Dataset row -> the app's alert fields. Nothing else leaves this function (no label, no group, no split)."""
    raw = str(row.get("raw_log") or "")
    m = re.search(r"EventID=(\d+)", raw)
    p = {"alert_id": str(row["id"]),
         "timestamp": (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "source": str(row.get("source") or "sysmon")[:CAPS["source"]],
         "rule_id": "dataset",
         "rule_title": "Sysmon: " + EVENTS.get(m.group(1), "event") if m else "Sysmon alert",
         "host": str(row.get("host") or "unknown-host")[:CAPS["host"]]}
    for key in ("user", "process", "command_line", "raw_log"):
        if row.get(key) not in (None, ""):
            p[key] = str(row[key])[:CAPS[key]]
    for key in ("src_ip", "dst_ip"):
        ip = _ip(row.get(key)) if row.get(key) else None
        if ip:
            p[key] = ip
    return p


def call(base, path, token=None, body=None, form=None):
    data, headers = None, {}
    if form is not None:
        data, headers = urllib.parse.urlencode(form).encode(), {"Content-Type": "application/x-www-form-urlencoded"}
    elif body is not None:
        data, headers = json.dumps(body).encode(), {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.load(r)


def find_password(arg):
    if arg:
        return arg
    if os.environ.get("DEMO_PASSWORD"):
        return os.environ["DEMO_PASSWORD"]
    env = Path(".env")
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("DEMO_PASSWORD="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return getpass.getpass("Password of the demo accounts: ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/eval/soc_alerts_labeled.jsonl")
    ap.add_argument("--split", default="val", choices=("train", "val", "test"))
    ap.add_argument("--n", type=int, default=8)
    ap.add_argument("--every", type=float, default=10.0, help="seconds between two alerts")
    ap.add_argument("--ids", nargs="+")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--user", default="admin1")
    ap.add_argument("--password")
    ap.add_argument("--investigate", action="store_true", help="also start the agent on each alert (slow with the model)")
    ap.add_argument("--hide-gold", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="show what would be sent, send nothing")
    a = ap.parse_args()
    if a.split == "test":
        sys.exit("The test split is kept for the final evaluation. Use val (default) or train.")
    chosen = pick(load_rows(a.data, a.split), a.n, a.seed, a.ids)
    if not chosen:
        sys.exit("No alert selected.")
    token = None
    if not a.dry_run:
        token = call(a.api, "/login", form={"username": a.user, "password": find_password(a.password)})["access_token"]
    for i, row in enumerate(chosen, 1):
        payload = to_payload(row)
        gold = "" if a.hide_gold else f"   [truth, not sent: {row.get('verdict')} {row.get('mitre_technique')}]"
        if a.dry_run:
            print(json.dumps(payload)[:300], gold)
            continue
        try:
            call(a.api, "/alerts", token, body=payload)
            print(f"{i}/{len(chosen)} sent {payload['alert_id']} on {payload['host']}{gold}")
        except urllib.error.HTTPError as e:
            print(f"{i}/{len(chosen)} {payload['alert_id']}: refused ({e.code} {e.read().decode()[:120]})")
            continue
        if a.investigate:
            try:
                r = call(a.api, f"/alerts/{payload['alert_id']}/investigate", token, body={})
                inv = r["investigation"]
                print(f"      investigation: {inv.get('verdict')}, risk {inv.get('risk_level')}, "
                      f"{len(r.get('actions', []))} action(s)")
            except urllib.error.HTTPError as e:
                print(f"      investigation failed ({e.code})")
        if i < len(chosen):
            time.sleep(a.every)


if __name__ == "__main__":
    main()
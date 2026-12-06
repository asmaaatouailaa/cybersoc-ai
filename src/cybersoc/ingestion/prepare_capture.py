"""Benign capture -> clean EVTX copies + anonymized, de-duplicated candidate alerts.

Input : data/raw/benign/*.evtx            (your Sysmon captures, never committed)
Output: data/raw/benign/clean/*.evtx      (damaged tail removed, for Chainsaw)
        data/interim/alerts_benign_candidates.jsonl
"""
import argparse, json, re, hashlib
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from evtx import PyEvtxParser

RAW = Path("data/raw/benign")          # overridden by --dir
CLEAN = RAW / "clean"
OUT = Path("data/interim/alerts_benign_candidates.jsonl")
VERDICT, PREFIX, IDP = "benign", "benign", "B"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
# keep identical to build_alerts.py so both classes look the same
DROP = {"RuleName", "UtcTime", "ProcessGuid", "ParentProcessGuid",
        "LogonGuid", "CreationUtcTime"}
CHUNK, HEADER = 65536, 4096


def trim_evtx(src, dst):
    """Copy only the leading valid chunks (the tail of these files is random bytes)."""
    d = src.read_bytes()
    if d[:8] != b"ElfFile\x00":
        raise ValueError(f"{src.name}: not an EVTX file")
    ok = 0
    while HEADER + (ok + 1) * CHUNK <= len(d) and \
            d[HEADER + ok * CHUNK: HEADER + ok * CHUNK + 8] == b"ElfChnk\x00":
        ok += 1
    dst.write_bytes(d[:HEADER + ok * CHUNK])
    return ok, (len(d) - HEADER) // CHUNK


def parse(path):
    events = []
    for r in PyEvtxParser(str(path)).records():
        root = ET.fromstring(r["data"])
        s = root.find(NS + "System")
        fields, unnamed = {}, 0
        ed = root.find(NS + "EventData")
        if ed is not None:
            for d in ed:
                if d.get("Name"):
                    fields[d.get("Name")] = d.text or ""
                elif d.text and d.text.strip():
                    unnamed += 1
                    fields[f"Data{unnamed}"] = d.text.strip()
        events.append({"event_id": s.findtext(NS + "EventID"),
                       "provider": s.find(NS + "Provider").get("Name"),
                       "computer": s.findtext(NS + "Computer"),
                       "time": s.find(NS + "TimeCreated").get("SystemTime"),
                       "fields": fields})
    return events


class Anonymizer:
    """Consistent replacement of anything that identifies your machine or you."""
    def __init__(self, events):
        txt = json.dumps(events)
        self.hosts = {h: f"WS-{21 + i:03d}" for i, h in enumerate(
            sorted({e["computer"] for e in events} |
                   set(re.findall(r"\b(?:DESKTOP|LAPTOP)-[A-Z0-9]{5,8}\b", txt))))}
        users = set(re.findall(r"\\\\Users\\\\([^\\\\\"]+)", txt))
        users |= {u.split("\\\\")[-1] for u in re.findall(r"\"User\": \"([^\"]+)\"", txt)}
        users = {u for u in users if u.lower() not in
                 {"public", "default", "all users", "default user", "system",
                  "local service", "network service", "-"}}
        self.users = {u: f"user{i + 1:02d}" for i, u in enumerate(sorted(users))}
        self.ips = {}

    def _ip(self, m):
        ip = m.group(0)
        self.ips.setdefault(ip, f"10.0.{len(self.ips) // 200 + 1}.{len(self.ips) % 200 + 10}")
        return self.ips[ip]

    def __call__(self, s):
        for h, n in self.hosts.items():
            s = re.sub(re.escape(h), n, s, flags=re.I)
        for u, n in self.users.items():
            s = re.sub(re.escape(u), n, s, flags=re.I)
        s = re.sub(r"S-1-5-21-\d+-\d+-\d+", "S-1-5-21-1000000001-1000000002-1000000003", s)
        s = re.sub(r"\b(?:192\.168|10|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b", self._ip, s)
        for h in self.hosts:                                         # the domain part of host.domain.local
            if "." in h:
                s = re.sub(re.escape(h.split(".", 1)[1]), "corp.local", s, flags=re.I)
        s = re.sub(r"SOCTest\d*", "task01", s)                      # names that only exist in your test scripts
        s = re.sub(r"soc_admin|soc_?test", "workdir", s, flags=re.I)
        s = re.sub(r"\bfe80:[0-9a-fA-F:]+", "fe80:0:0:0:0:0:0:1", s)
        return s


def norm(s):
    s = re.sub(r"\{[0-9a-fA-F-]{36}\}", "{G}", s)
    s = re.sub(r"S-1-5-21-[\d-]+", "S-1-5-21-X", s)
    s = re.sub(r"\d{4,}", "N", s)
    return s.lower()


def signature(e):
    f = e["fields"]
    img = (f.get("Image") or f.get("SourceImage") or "").split("\\")[-1].lower()
    tgt = (f.get("TargetObject") or f.get("TargetFilename") or f.get("ImageLoaded")
           or f.get("TargetImage") or f.get("CommandLine") or f.get("QueryName")
           or f.get("DestinationIp") or "")
    return (e["event_id"], img, norm(tgt)[:70]), (img or "unknown")


def render(e):
    parts = [f"EventID={e['event_id']}", f"Provider={e['provider']}"]
    for k, v in e["fields"].items():
        if v and k not in DROP:
            parts.append(f"{k}={v[:300]}")
    return " ".join(parts)


def split_of(group):
    h = int(hashlib.sha256(group.encode()).hexdigest(), 16) % 100
    return "train" if h < 70 else "val" if h < 85 else "test"


def main():
    global RAW, CLEAN, OUT, VERDICT, PREFIX, IDP
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="data/raw/benign")
    ap.add_argument("--out", default="data/interim/alerts_benign_candidates.jsonl")
    ap.add_argument("--verdict", default="benign")
    ap.add_argument("--prefix", default="benign")
    ap.add_argument("--idp", default="B")
    a = ap.parse_args()
    RAW, OUT, VERDICT, PREFIX, IDP = Path(a.dir), Path(a.out), a.verdict, a.prefix, a.idp
    CLEAN = RAW / "clean"
    CLEAN.mkdir(parents=True, exist_ok=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in RAW.glob("*.evtx"))
    if not files:
        raise SystemExit(f"no .evtx files in {RAW}")
    events = []
    for p in files:
        ok, total = trim_evtx(p, CLEAN / p.name)
        evs = parse(CLEAN / p.name)
        print(f"{p.name}: {ok}/{total} valid chunks, {len(evs)} events")
        for e in evs:
            e["capture"] = p.stem
        events += evs
    anon = Anonymizer(events)
    print("anonymized: hosts", len(anon.hosts), "| users", len(anon.users))

    seen, rows = set(), []
    for e in sorted(events, key=lambda x: x["time"]):
        sig, exe = signature(e)
        if sig in seen:
            continue
        seen.add(sig)
        f = e["fields"]
        raw = anon(render(e))
        group = f"{PREFIX}/{exe}"
        rows.append({
            "source": "sysmon", "raw_log": raw,
            "host": anon(e["computer"]),
            "user": anon(f["User"]) if f.get("User") else None,
            "ip": anon(f["SourceIp"]) if f.get("SourceIp") and f["SourceIp"] != "-" else
                  (anon(f["DestinationIp"]) if f.get("DestinationIp") else None),
            "timestamp": e["time"], "verdict": VERDICT, "mitre_technique": None,
            "severity": None, "recommended_action": None, "group": group,
            "split": split_of(group), "label_source": "own_capture:" + PREFIX,
            "event_filter": "dedup by (event id, process, target)", "needs_review": True})
    for i, r in enumerate(rows, 1):
        r["id"] = f"{IDP}{i:05d}"
    with open(OUT, "w", encoding="utf-8") as out:
        for r in rows:
            out.write(json.dumps(r) + "\n")

    blob = "\n".join(json.dumps(r) for r in rows)
    leaks = [x for x in list(anon.hosts) + list(anon.users) if x.lower() in blob.lower()]
    print(f"\nevents read: {len(events)} | unique candidates written: {len(rows)}")
    print("by event id:", dict(Counter(r["raw_log"].split()[0] for r in rows)))
    print("groups:", len({r['group'] for r in rows}),
          "| rows per split:", dict(Counter(r["split"] for r in rows)))
    print("LEAK CHECK (must be empty):", leaks)


if __name__ == "__main__":
    main()
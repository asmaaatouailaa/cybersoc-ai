import json
import xml.etree.ElementTree as ET
from pathlib import Path
from collections import Counter
from evtx import PyEvtxParser

ROOT = Path("data/raw/evtx-attack-samples")
OUT = Path("data/interim/evtx_events.jsonl")
SKIP = {".vscode", "EVTX_ATT&CK_Metadata"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

def parse_event(xml_text):
    root = ET.fromstring(xml_text)
    sysn = root.find(NS + "System")
    ev = {
        "event_id": sysn.findtext(NS + "EventID"),
        "provider": sysn.find(NS + "Provider").get("Name"),
        "channel": sysn.findtext(NS + "Channel"),
        "computer": sysn.findtext(NS + "Computer"),
        "time": sysn.find(NS + "TimeCreated").get("SystemTime"),
    }
    fields = {}
    ed = root.find(NS + "EventData")
    if ed is not None:
        unnamed = 0
        for d in ed:
            if d.get("Name"):
                fields[d.get("Name")] = (d.text or "")
            elif d.text and d.text.strip():
                unnamed += 1
                fields[f"Data{unnamed}"] = d.text.strip()
    ud = root.find(NS + "UserData")
    if ud is not None:
        for child in ud.iter():
            if child.text and child.text.strip():
                fields[child.tag.split("}")[-1]] = child.text.strip()
    ev["fields"] = fields
    return ev

def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    files = [p for p in ROOT.rglob("*.evtx")
             if not (set(p.relative_to(ROOT).parts) & SKIP)]
    n_events, n_errors = 0, 0
    per_tactic = Counter()
    with open(OUT, "w", encoding="utf-8") as out:
        for path in sorted(files):
            rel = path.relative_to(ROOT)
            tactic = rel.parts[0]
            try:
                records = list(PyEvtxParser(str(path)).records())
            except Exception as e:
                print("FILE ERROR", rel, e)
                continue
            for i, r in enumerate(records):
                try:
                    ev = parse_event(r["data"])
                except Exception:
                    n_errors += 1
                    continue
                ev.update({"source_file": str(rel).replace("\\", "/"),
                           "tactic_folder": tactic, "record_index": i})
                out.write(json.dumps(ev) + "\n")
                n_events += 1
                per_tactic[tactic] += 1
    print(f"files: {len(files)}  events: {n_events}  parse errors: {n_errors}")
    for t, c in per_tactic.most_common():
        print(f"  {t}: {c}")

if __name__ == "__main__":
    main()
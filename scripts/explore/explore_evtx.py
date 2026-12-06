from pathlib import Path
from Evtx.Evtx import Evtx

base = Path("data/raw/evtx-attack-samples")
print("Folders:", sorted(p.name for p in base.iterdir() if p.is_dir() and not p.name.startswith(".")))

files = sorted(base.rglob("*.evtx"))
print("EVTX files:", len(files))

with Evtx(str(files[0])) as log:
    print("\nFILE:", files[0])
    for i, record in enumerate(log.records()):
        print(record.xml()[:900])
        print("---")
        if i == 1:
            break

        
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

AUDIT_FILE = Path(__file__).parent / "audit.jsonl"
_lock = threading.Lock()


def log_event(event: str, **fields) -> dict:
    """Ajoute une ligne JSON au journal d'audit."""
    entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **fields}
    with _lock:
        with AUDIT_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def read_events(limit: int = 200) -> list[dict]:
    if not AUDIT_FILE.exists():
        return []
    events = []
    for line in AUDIT_FILE.read_text(encoding="utf-8-sig").splitlines()[-limit:]:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue          # ignore une ligne corrompue au lieu de planter /audit
    return events
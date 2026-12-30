import hashlib
import json


def action_fingerprint(action: dict) -> str:
    """Empreinte SHA-256 de tout ce que l'approbateur voit et approuve."""
    core = {
        "action_id": action.get("action_id"),
        "type": action.get("type"),
        "target": action.get("target", ""),
        "params": action.get("params", {}),
        "justification": action.get("justification"),
        "risk_level": action.get("risk_level"),
    }
    blob = json.dumps(core, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
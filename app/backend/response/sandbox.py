from datetime import datetime, timezone

def execute_sandbox(action: dict) -> dict:
    """Mock S1 : simulation. Aucune action réelle, jamais."""
    log = (f"[SANDBOX] {datetime.now(timezone.utc).isoformat()} "
           f"{action['type']} sur {action['target']} (simulé)")
    return {"status": "executed", "log": log}
from datetime import datetime, timezone
from audit import log_event
from response.validate import validate_action, RECOMMENDATION_ONLY


def execute_sandbox(action: dict) -> dict:
    """Simulation uniquement : aucune action réelle, aucun accès réseau."""
    aid = action.get("action_id", "?")

    # 1. Revalidation obligatoire juste avant l'exécution
    check = validate_action(action)
    if not check["ok"]:
        log_event("sandbox_refused", action_id=aid, reason="validation", errors=check["errors"])
        return {"status": "rejected", "log": "Refusé : " + "; ".join(check["errors"])}

    # 2. Approbation humaine obligatoire
    if action.get("status") != "approved":
        log_event("sandbox_refused", action_id=aid, reason="not_approved",
                  status=action.get("status"))
        return {"status": "rejected", "log": "Refusé : action non approuvée"}
        # 1b. Les recommandations ne sont jamais exécutées
    if action["type"] in RECOMMENDATION_ONLY:
        log_event("sandbox_refused", action_id=aid, reason="recommendation_only",
                  type=action["type"])
        return {"status": "rejected", "log": "Recommandation seulement : non exécutable"}

    # 3. Simulation
    log = (f"[SANDBOX] {datetime.now(timezone.utc).isoformat()} "
           f"{action['type']} sur {action['target']} (simulé)")
    log_event("sandbox_executed", action_id=aid, type=action["type"],
              target=action["target"], simulated=True)
    return {"status": "executed", "log": log}
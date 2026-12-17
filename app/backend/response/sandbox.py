import hmac
from datetime import datetime, timezone
from audit import log_event
from response.validate import validate_action, RECOMMENDATION_ONLY
from response.integrity import action_fingerprint


def execute_sandbox(action: dict, approved_hash: str | None = None) -> dict:
    """Simulation uniquement : aucune action réelle, aucun accès réseau."""
    aid = action.get("action_id", "?")

    # 1. Revalidation obligatoire juste avant l'exécution
    check = validate_action(action)
    if not check["ok"]:
        log_event("sandbox_refused", action_id=aid, reason="validation", errors=check["errors"])
        return {"status": "rejected", "log": "Refusé : " + "; ".join(check["errors"])}

    # 1b. Les recommandations ne sont jamais exécutées
    if action["type"] in RECOMMENDATION_ONLY:
        log_event("sandbox_refused", action_id=aid, reason="recommendation_only",
                  type=action["type"])
        return {"status": "rejected", "log": "Recommandation seulement : non exécutable"}

    # 2. Approbation humaine obligatoire
    if action.get("status") != "approved":
        log_event("sandbox_refused", action_id=aid, reason="not_approved",
                  status=action.get("status"))
        return {"status": "rejected", "log": "Refusé : action non approuvée"}

    # 2b. L'action exécutée doit être exactement celle qui a été approuvée
    if not approved_hash:
        log_event("sandbox_refused", action_id=aid, reason="no_approval_hash")
        return {"status": "rejected", "log": "Refusé : aucune empreinte d'approbation"}
    current = action_fingerprint(action)
    if not hmac.compare_digest(current, approved_hash):
        log_event("sandbox_refused", action_id=aid, reason="modified_after_approval",
                  approved=approved_hash[:12], current=current[:12])
        return {"status": "rejected", "log": "Refusé : l'action a été modifiée après son approbation"}

    # 3. Simulation
    log = (f"[SANDBOX] {datetime.now(timezone.utc).isoformat()} "
           f"{action['type']} sur {action['target']} (simulé)")
    log_event("sandbox_executed", action_id=aid, type=action["type"],
              target=action["target"], simulated=True, approval_hash=approved_hash[:12])
    return {"status": "executed", "log": log}
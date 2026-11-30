from pydantic import ValidationError
from models import Action

def validate_action(action: dict) -> dict:
    """Mock S1 : schéma seulement. S2 : liste blanche, paramètres, cibles protégées."""
    try:
        Action(**action)
    except ValidationError as e:
        return {"ok": False, "errors": [str(err["msg"]) for err in e.errors()]}
    return {"ok": True, "errors": []}
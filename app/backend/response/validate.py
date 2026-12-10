import ipaddress
import re
from pydantic import ValidationError
from models import Action
from inventory import (KNOWN_HOSTS, KNOWN_ACCOUNTS, PROTECTED_HOSTS,
                       PROTECTED_ACCOUNTS, PROTECTED_NETWORKS, PROTECTED_IPS)

ALLOWLIST = {"isolate_host", "block_ip", "disable_account"}
SAFE_CHARS = re.compile(r"^[A-Za-z0-9._\-]+$")   # bloque ; | & $ ` espaces, etc.
ALLOWED_PARAMS = {"isolate_host": set(), "block_ip": {"duration_min"}, "disable_account": set()}


def _check_ip(target: str, errors: list):
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        errors.append(f"IP invalide : {target!r}")
        return
    if ip in PROTECTED_IPS or any(ip in net for net in PROTECTED_NETWORKS):
        errors.append(f"Cible protégée (IP) : {target}")


def validate_action(action: dict) -> dict:
    errors: list[str] = []

    # 1. Schéma
    try:
        a = Action(**action)
    except ValidationError as e:
        return {"ok": False, "errors": [f"Schéma : {err['loc']} {err['msg']}" for err in e.errors()]}
    t, target = a.type.value, a.target

    # 2. Liste blanche
    if t not in ALLOWLIST:
        errors.append(f"Action hors liste blanche : {t}")
        return {"ok": False, "errors": errors}

    # 3. Caractères suspects (injection de commande)
    if not SAFE_CHARS.match(target):
        errors.append("Cible : caractères interdits")
    for k, v in a.params.items():
        if k not in ALLOWED_PARAMS[t]:
            errors.append(f"Paramètre non autorisé : {k}")
        elif not isinstance(v, int) or not (1 <= v <= 1440):
            errors.append(f"Paramètre {k} invalide (entier 1 à 1440)")

    # 4. Paramètres métier + cibles protégées
    if not errors:
        if t == "isolate_host":
            if target not in KNOWN_HOSTS:
                errors.append(f"Hôte inconnu : {target}")
            if target in PROTECTED_HOSTS:
                errors.append(f"Cible protégée (hôte) : {target}")
        elif t == "block_ip":
            _check_ip(target, errors)
        elif t == "disable_account":
            if target.lower() not in KNOWN_ACCOUNTS:
                errors.append(f"Compte inconnu : {target}")
            if target.lower() in PROTECTED_ACCOUNTS:
                errors.append(f"Cible protégée (compte) : {target}")

    return {"ok": not errors, "errors": errors}
import ipaddress
import re
from pydantic import ValidationError
from models import Action
from inventory import (KNOWN_HOSTS, KNOWN_ACCOUNTS, PROTECTED_HOSTS,
                       PROTECTED_ACCOUNTS, PROTECTED_NETWORKS, PROTECTED_IPS)

EXECUTABLE = {"isolate_host", "block_ip", "disable_account"}
RECOMMENDATION_ONLY = {"reset_password_ticket", "quarantine_file", "create_ticket", "no_action"}
ALLOWLIST = EXECUTABLE | RECOMMENDATION_ONLY
ALIASES = {"disable_user": "disable_account"}      # nom utilisé par Lina

SAFE_CHARS = re.compile(r"^[A-Za-z0-9._\-]+$")                  # bloque ; | & $ ` espaces
PATH_CHARS = re.compile(r"^[A-Za-z0-9._\-\\/: ()]{1,260}$")     # chemin Windows, sans métacaractères
NO_CONTROL = re.compile(r"^[^\x00-\x1f\x7f]{0,300}$")           # texte libre sans caractères de contrôle
SEVERITIES = {"low", "medium", "high", "critical"}
NEEDS_TARGET = EXECUTABLE | {"reset_password_ticket", "quarantine_file"}


def normalize_type(action: dict) -> dict:
    """À appeler une fois, à l'entrée : disable_user -> disable_account."""
    t = action.get("type")
    return {**action, "type": ALIASES.get(t, t)}


# --- règles de paramètres : param -> fonction(valeur, cible) -> message d'erreur ou None
def _equals_target(name):
    return lambda v, target: None if v == target else f"{name} doit être égal à la cible"

def _duration(v, target):
    ok = isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 1440
    return None if ok else "duration_min invalide (entier 1 à 1440)"

def _safe_id(v, target):
    return None if isinstance(v, str) and SAFE_CHARS.match(v) else "alert_id invalide"

def _text(v, target):
    return None if isinstance(v, str) and NO_CONTROL.match(v) else "résumé invalide (300 car. max, sans caractères de contrôle)"

def _severity(v, target):
    return None if v in SEVERITIES else f"sévérité invalide (attendu : {sorted(SEVERITIES)})"

PARAM_RULES = {
    "isolate_host": {"host": _equals_target("host")},
    "block_ip": {"ip": _equals_target("ip"), "duration_min": _duration},
    "disable_account": {"user": _equals_target("user")},
    "reset_password_ticket": {"user": _equals_target("user")},
    "quarantine_file": {},
    "create_ticket": {"alert_id": _safe_id, "summary": _text, "severity": _severity},
    "no_action": {},
}


def _check_ip(target: str, errors: list):
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        errors.append(f"IP invalide : {target!r}")
        return
    if not ip.is_global:                              # privée RFC1918, loopback, link-local, réservée...
        errors.append(f"IP non externe : {target}")
        return
    if ip in PROTECTED_IPS or any(ip in net for net in PROTECTED_NETWORKS):
        errors.append(f"Cible protégée (IP) : {target}")


def _check_against_alert(t: str, a: Action, alert: dict, errors: list):
    """La cible doit venir de l'alerte, pas du texte généré par le modèle."""
    target = a.target
    if t == "isolate_host" and target != alert.get("host"):
        errors.append("Cible absente de l'alerte (host)")
    elif t == "block_ip" and target not in {alert.get("dst_ip"), alert.get("src_ip")}:
        errors.append("Cible absente de l'alerte (src_ip / dst_ip)")
    elif t in {"disable_account", "reset_password_ticket"} and target != alert.get("user"):
        errors.append("Cible absente de l'alerte (user)")
    elif t == "quarantine_file":
        text = " ".join(str(alert.get(k, "")) for k in ("process", "command_line", "raw_log"))
        if target not in text:
            errors.append("Chemin absent de l'alerte (process / command_line / raw_log)")
    elif t == "create_ticket" and "alert_id" in a.params and a.params["alert_id"] != alert.get("alert_id"):
        errors.append("alert_id du ticket différent de l'alerte")


def validate_action(action: dict, alert: dict | None = None) -> dict:
    errors: list[str] = []

    # 1. Schéma
    try:
        a = Action(**action)
    except ValidationError as e:
        return {"ok": False, "errors": [f"Schéma : {err['loc']} {err['msg']}" for err in e.errors()]}
    t, target = a.type.value, a.target

    # 2. Liste blanche
    if t not in ALLOWLIST:
        return {"ok": False, "errors": [f"Action hors liste blanche : {t}"]}

    # 3. Cible : présence et caractères
    if t in NEEDS_TARGET and not target:
        errors.append("Cible obligatoire")
    elif t == "quarantine_file" and target:
        if not PATH_CHARS.match(target) or ".." in re.split(r"[\\/]", target):
            errors.append("Chemin de fichier invalide")
    elif target and not SAFE_CHARS.match(target):
        errors.append("Cible : caractères interdits")

    # 4. Paramètres
    rules = PARAM_RULES[t]
    for k, v in a.params.items():
        if k not in rules:
            errors.append(f"Paramètre non autorisé : {k}")
        else:
            msg = rules[k](v, target)
            if msg:
                errors.append(msg)

    # 5. Règles métier et cibles protégées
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

    # 6. Cohérence avec l'alerte (si fournie)
    if not errors and alert is not None:
        _check_against_alert(t, a, alert, errors)

    return {"ok": not errors, "errors": errors}
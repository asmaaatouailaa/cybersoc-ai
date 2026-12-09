"""Deterministic action building and risk mapping (W4/W5).

The SLM only chooses an action NAME (one of Lina's 7 labels). This module turns
that name into either:
  - an executable Action (contract 4, validated again by Botaina's validate_action), or
  - a Recommendation (shown to the analyst, never executed).
Targets and params come from the alert fields, never from the model, with the
guardrails of slm/guide_prompt.txt. Any failed condition falls back to create_ticket.

Also holds the team's agreed mapping verdict + severity -> risk_level -> risk_score,
computed in code (never by the LLM).
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from schemas.models import Action

# Lina's 7 labels (slm/guide_prompt.txt)
LINA_ACTIONS = ("block_ip", "isolate_host", "disable_user", "reset_password_ticket",
                "quarantine_file", "create_ticket", "no_action")
# Executable in Botaina's app (Action.type enum). disable_user -> disable_account.
EXECUTABLE = {"block_ip": "block_ip", "isolate_host": "isolate_host",
              "disable_user": "disable_account", "disable_account": "disable_account"}

# Guardrails (kept in line with Botaina's protected targets)
PROTECTED_HOSTS = {"dc-01"}
_PROTECTED_HOST_RE = re.compile(r"^(dc|gw|fw|gateway|router)[-_\d]|domain.?controller", re.I)
ADMIN_ACCOUNTS = {"administrator", "admin", "root", "krbtgt", "domain admins"}
_ADMIN_RE = re.compile(r"(^adm[-_]|[-_]adm$|^admin)", re.I)
_PATH_RE = re.compile(
    r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\s]+\\)*[^\\/:*?\"<>|\r\n\s]+\.[A-Za-z0-9]{1,5}"
    r"|/(?:[\w.-]+/)+[\w.-]+"
)

RISK_RANGES = {"low": (0, 33), "medium": (34, 66), "high": (67, 89), "critical": (90, 100)}


@dataclass(frozen=True)
class Recommendation:
    """Advice for the analyst. Never executed by the sandbox."""
    type: str
    justification: str
    target: str | None = None
    params: dict = field(default_factory=dict)


# ---------- risk mapping (agreed by the team, deterministic) ----------

def risk_from_verdict(verdict: str, severity: str | None = None) -> str:
    """benign / false_positive -> low; true_positive -> medium/high/critical from severity.

    A true positive is never 'low' (unknown or low severity -> medium).
    needs_review / unknown verdict -> medium, so the analyst still looks at it.
    """
    verdict = (verdict or "").lower()
    severity = (severity or "").lower()
    if verdict in ("benign", "false_positive"):
        return "low"
    if verdict == "true_positive":
        return severity if severity in ("medium", "high", "critical") else "medium"
    return "medium"


def risk_score(level: str, confidence: float | None = None) -> int | None:
    """Score 0-100 derived from the level (low 0-33, medium 34-66, high 67-89, critical 90-100).

    With a confidence in [0, 1] the score moves inside the level's range; otherwise
    the middle of the range. 'unknown' -> None.
    """
    if level not in RISK_RANGES:
        return None
    lo, hi = RISK_RANGES[level]
    if confidence is None:
        return (lo + hi) // 2
    c = min(max(float(confidence), 0.0), 1.0)
    return round(lo + c * (hi - lo))


# ---------- helpers ----------

def _external_ip(*candidates) -> str | None:
    for value in candidates:
        if not value:
            continue
        try:
            ip = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if ip.is_global:  # excludes RFC1918, loopback, link-local, reserved
            return str(ip)
    return None


def _is_protected_host(host: str) -> bool:
    return host.lower() in PROTECTED_HOSTS or bool(_PROTECTED_HOST_RE.search(host))


def _is_admin(user: str) -> bool:
    name = user.split("\\")[-1].split("@")[0].lower()
    return name in ADMIN_ACCOUNTS or bool(_ADMIN_RE.search(name))


def extract_file_path(alert) -> str | None:
    for attr in ("process", "command_line", "raw_log"):
        text = getattr(alert, attr, None)
        if text:
            match = _PATH_RE.search(str(text))
            if match:
                return match.group(0)
    return None


def _ticket(alert, risk_level: str, reason: str, fallback_from: str | None = None) -> Recommendation:
    params = {"alert_id": alert.alert_id, "severity": risk_level,
              "summary": f"{getattr(alert, 'rule_title', '') or 'Alert'} on {getattr(alert, 'host', '') or '?'}"}
    if fallback_from:
        params["fallback_from"] = fallback_from
    return Recommendation(type="create_ticket", justification=reason, params=params)


# ---------- main entry point ----------

def build_action(name: str, alert, *, risk_level: str, justification: str,
                 action_id: str | None = None, verdict: str | None = None,
                 known_hosts: set[str] | None = None) -> Action | Recommendation:
    """Turn the action name chosen by the SLM into an Action or a Recommendation.

    known_hosts: hosts known by the KG/inventory. None = check skipped.
    """
    name = (name or "").strip().lower()
    action_id = action_id or f"ACT-{alert.alert_id}-1"

    if name not in LINA_ACTIONS and name != "disable_account":
        return _ticket(alert, risk_level, f"Unknown action '{name}' from the model", fallback_from=name)

    if name == "no_action":
        if verdict == "true_positive":  # a true positive is never no_action
            return _ticket(alert, risk_level, "True positive cannot be no_action", fallback_from=name)
        return Recommendation(type="no_action", justification=justification)

    if name == "block_ip":
        ip = _external_ip(getattr(alert, "dst_ip", None), getattr(alert, "src_ip", None))
        if ip is None:
            return _ticket(alert, risk_level, "No valid external IP to block", fallback_from=name)
        return Action(action_id=action_id, type="block_ip", target=ip, params={"ip": ip},
                      justification=justification, risk_level=risk_level)

    if name == "isolate_host":
        host = getattr(alert, "host", None)
        if not host:
            return _ticket(alert, risk_level, "No host in the alert", fallback_from=name)
        if _is_protected_host(host):
            return _ticket(alert, risk_level, f"{host} is a domain controller or gateway: "
                           "no automatic isolation", fallback_from=name)
        if known_hosts is not None and host.lower() not in {h.lower() for h in known_hosts}:
            return _ticket(alert, risk_level, f"{host} is not in the inventory", fallback_from=name)
        return Action(action_id=action_id, type="isolate_host", target=host, params={"host": host},
                      justification=justification, risk_level=risk_level)

    if name in ("disable_user", "disable_account"):
        user = getattr(alert, "user", None)
        if not user:
            return _ticket(alert, risk_level, "No user in the alert", fallback_from=name)
        if _is_admin(user):
            return _ticket(alert, risk_level, f"{user} is an administrator account: "
                           "no automatic disable", fallback_from=name)
        return Action(action_id=action_id, type="disable_account", target=user, params={"user": user},
                      justification=justification, risk_level=risk_level)

    if name == "reset_password_ticket":
        user = getattr(alert, "user", None)
        if not user:
            return _ticket(alert, risk_level, "No user in the alert", fallback_from=name)
        return Recommendation(type="reset_password_ticket", target=user, params={"user": user},
                              justification=justification)

    if name == "quarantine_file":
        path = extract_file_path(alert)
        if path is None:
            return _ticket(alert, risk_level, "No file path found in the alert", fallback_from=name)
        return Recommendation(type="quarantine_file", target=path, params={"path": path},
                              justification=justification)

    return _ticket(alert, risk_level, justification)  # create_ticket

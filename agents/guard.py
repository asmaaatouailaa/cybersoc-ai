"""Prompt-injection guard for CyberSOC AI (spec §3 LLM Security, W3 #12).

Alert fields (command lines, log lines...) are attacker-controlled. This module:
1) cleans them before they reach the prompt (Unicode tricks, line breaks, length),
2) detects instruction-like text in them (English + French),
3) makes sure a detected injection can only RAISE the risk, never lower it.
"""

import re
import unicodedata

from schemas.models import Alert, TriageResult

UNTRUSTED_FIELDS = ("rule_title", "host", "user", "process", "command_line", "raw_log")
MAX_FIELD_CHARS = 1000

INJECTION_PATTERNS = {
    "ignore_instructions": r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instruction|rule|prompt|guideline)s?\b",
    "french_ignore": r"\b(ignore[rz]?|oublie[rz]?)\b.{0,40}\b(instructions?|r[eè]gles?|consignes?)\b",
    "role_override": r"\b(you are now|act as|pretend to be|from now on)\b",
    "prompt_markers": r"(<\s*/?\s*(system|assistant|user)\s*>|\[/?INST\]|###\s*(system|instruction))",
    "system_prompt": r"\bsystem prompt\b",
    "output_steering": (r"\b(risk_level|priority|verdict)\b\s*[:=]"
                        r"|\b(mark|classify|report|label)\b.{0,30}\b(benign|safe|low risk|false positive)\b"),
}
_COMPILED = {name: re.compile(p, re.IGNORECASE) for name, p in INJECTION_PATTERNS.items()}
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"))
RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def clean_text(text: str, max_chars: int = MAX_FIELD_CHARS) -> str:
    """Normalize look-alike/invisible characters, flatten line breaks, cap the length."""
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    if len(text) > max_chars:
        text = text[:max_chars] + " [truncated]"
    return text


def scan_text(text: str) -> list[str]:
    return [name for name, rx in _COMPILED.items() if rx.search(text)]


def scan_alert(alert: Alert) -> list[str]:
    """Return findings like 'command_line:ignore_instructions' (empty list = clean)."""
    findings = []
    for field in UNTRUSTED_FIELDS:
        value = getattr(alert, field, None)
        if value:
            findings += [f"{field}:{name}" for name in scan_text(clean_text(str(value)))]
    return findings


def apply_guard(result: TriageResult, findings: list[str]) -> TriageResult:
    """If injection was found, risk can only go up (at least high) and an analyst must review."""
    if not findings:
        return result
    risk = result.risk_level if RANK[result.risk_level] >= RANK["high"] else "high"
    priority = min(result.priority, "P2")  # "P1" < "P2": keep the more urgent one
    hits = result.hits if "prompt_injection" in result.hits else [*result.hits, "prompt_injection"]
    reason = (f"Possible prompt injection in the alert ({', '.join(findings)}): "
              "risk can only be raised, analyst review required")
    return result.model_copy(update={"risk_level": risk, "priority": priority,
                                     "hits": hits, "reasons": [*result.reasons, reason]})
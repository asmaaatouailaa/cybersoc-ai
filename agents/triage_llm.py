"""LLM triage agent (W3, issue #12).

alert -> prompts/triage.v2.yaml -> LLM -> JSON -> TriageResult (Pydantic).
If the LLM is unavailable or answers badly, falls back to the keyword rules,
so the pipeline never breaks (and CI runs without any model).
Fields the model must not decide (alert_id, external_dst) are computed here.
Prompt-injection guard (agents/guard.py): fields are cleaned before the prompt,
and a detected injection can only raise the risk, whatever the model says.
"""

import json
import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import ValidationError

from agents.guard import apply_guard, clean_text, scan_alert
from agents.llm import LLM, LLMError
from schemas.models import Alert, TriageResult

PROMPT_PATH = Path(__file__).resolve().parents[1] / "prompts" / "triage.v2.yaml"
SUSPICIOUS = ("powershell", "-enc", "mimikatz", "lsass", "psexec", "procdump")
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "unknown": "P3", "low": "P4"}


def is_external(alert: Alert) -> bool:
    return alert.dst_ip is not None and alert.dst_ip.is_global


def alert_text(alert: Alert) -> str:
    return " ".join(filter(None, [alert.rule_title, alert.process, alert.command_line]))


@lru_cache(maxsize=4)
def load_prompt(path: str = str(PROMPT_PATH)) -> dict:
    """Read the prompt file with safe_load (never yaml.load on files)."""
    spec = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    missing = [k for k in ("version", "system", "user", "input_variables") if k not in spec]
    if missing:
        raise ValueError(f"prompt file {path} is missing keys: {missing}")
    return spec


def render_prompt(alert: Alert, spec: dict) -> tuple[str, str]:
    values = {}
    for name in spec["input_variables"]:
        value = getattr(alert, name, None)
        values[name] = "n/a" if value is None else clean_text(str(value))
    return spec["system"], spec["user"].format(**values)


def parse_triage(raw: str, alert: Alert) -> TriageResult:
    """Extract the JSON object from the answer and validate it as a TriageResult."""
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if not match:
        raise ValueError("no JSON object in the LLM answer")
    data = json.loads(match.group(0))
    if not isinstance(data, dict):
        raise ValueError("LLM answer is not a JSON object")
    data = {k: v for k, v in data.items() if k in TriageResult.model_fields}
    if isinstance(data.get("risk_level"), str):
        data["risk_level"] = data["risk_level"].strip().lower()
    if isinstance(data.get("priority"), str):
        data["priority"] = data["priority"].strip().upper()
    data["alert_id"] = alert.alert_id          # never trust the model for this
    data["external_dst"] = is_external(alert)  # computed from the alert, not guessed
    # Small models often answer "a, b" instead of ["a", "b"]: turn such strings into lists
    if isinstance(data.get("hits"), str):
        data["hits"] = [h.strip() for h in data["hits"].split(",") if h.strip()]
    if isinstance(data.get("reasons"), str):
        data["reasons"] = [data["reasons"].strip()]
    return TriageResult.model_validate(data)


def rule_based_triage(alert: Alert) -> TriageResult:
    """W2 keyword rules, kept as baseline and fallback."""
    hits = [k for k in SUSPICIOUS if k in alert_text(alert).lower()]
    external = is_external(alert)
    if hits and external:
        risk = "high"
    elif hits or external:
        risk = "medium"
    else:
        risk = "low"
    reasons = []
    if hits:
        reasons.append(f"Suspicious keywords: {', '.join(hits)}")
    if external:
        reasons.append(f"Destination {alert.dst_ip} is a public IP")
    if not reasons:
        reasons.append("No suspicious keyword and no external destination")
    return TriageResult(alert_id=alert.alert_id, priority=PRIORITY[risk], risk_level=risk,
                        hits=hits, external_dst=external, reasons=reasons)


def triage_alert(alert: Alert, llm: LLM | None = None) -> tuple[TriageResult, str]:
    """Return (result, source). source = model name, "rules" or "rules (fallback)"."""
    findings = scan_alert(alert)
    if llm is None:
        return apply_guard(rule_based_triage(alert), findings), "rules"
    system, user = render_prompt(alert, load_prompt())
    try:
        return apply_guard(parse_triage(llm.chat(system, user), alert), findings), llm.name
    except (LLMError, ValueError, ValidationError) as exc:
        result = rule_based_triage(alert)
        update = {"reasons": [*result.reasons, f"LLM fallback ({type(exc).__name__})"]}
        if result.risk_level == "low":  # the LLM failed: "no keyword" is no proof the alert is benign
            update.update(risk_level="medium", priority=PRIORITY["medium"])
        result = result.model_copy(update=update)
        return apply_guard(result, findings), "rules (fallback)"
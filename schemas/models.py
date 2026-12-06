"""Pydantic models shared by the agents and the web app (W2, issue #8).

Formats aligned with Botaina's API:
- Alert: fields from app/backend/mock_data.py
- Action: "contract 4"
"""

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskLevel = Literal["unknown", "low", "medium", "high", "critical"]
ActionType = Literal["isolate_host", "block_ip", "disable_account"]  # to agree with Botaina
ActionStatus = Literal["proposed", "approved", "rejected", "executed", "failed"]
Verdict = Literal["true_positive", "false_positive", "benign", "needs_review"]


class StrictModel(BaseModel):
    """Base: reject unknown fields so format mismatches fail loudly."""

    model_config = ConfigDict(extra="forbid")


class Alert(StrictModel):
    alert_id: str = Field(min_length=1)
    timestamp: datetime
    source: str
    rule_id: str
    rule_title: str
    host: str
    user: str | None = None
    src_ip: IPv4Address | IPv6Address | None = None
    dst_ip: IPv4Address | IPv6Address | None = None
    process: str | None = None
    command_line: str | None = None
    raw_log: str | None = None


class Action(StrictModel):
    """Contract 4: one action proposed by the response agent."""

    action_id: str = Field(min_length=1)
    type: ActionType
    target: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)
    justification: str = Field(min_length=1)
    risk_level: RiskLevel
    status: ActionStatus = "proposed"


class Investigation(StrictModel):
    """What run_investigation(alert) returns to the web app."""

    incident_id: str = Field(min_length=1)
    alert_id: str
    verdict: Verdict
    summary: str
    risk_level: RiskLevel
    hypotheses: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    proposed_actions: list[Action] = Field(default_factory=list)


class IncidentState(BaseModel):
    """Shared state passed between LangGraph nodes (replaces the W1 TypedDict)."""

    alert: Alert
    context: dict[str, Any] = Field(default_factory=dict)
    hypotheses: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    risk: RiskLevel = "unknown"
    verdict: Verdict | None = None
    proposed_actions: list[Action] = Field(default_factory=list)
    approvals: list[str] = Field(default_factory=list)
    audit_ids: list[str] = Field(default_factory=list)
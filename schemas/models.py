"""Pydantic models shared by the agents and the web app (W2, issue #8).

Formats aligned with Botaina's API:
- Alert: fields from app/backend/mock_data.py
- Action / ResponseAction: "contract 4"
- AuditEvent: app/backend/audit.py log_event() -> {"ts", "event", **fields}
"""

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskLevel = Literal["unknown", "low", "medium", "high", "critical"]
ActionType = Literal["isolate_host", "block_ip", "disable_account"]  # to agree with Botaina
ActionStatus = Literal["proposed", "approved", "rejected", "executed", "failed"]
Verdict = Literal["true_positive", "false_positive", "benign", "needs_review"]
Priority = Literal["P1", "P2", "P3", "P4"]
InvestigationStatus = Literal["awaiting_approval", "closed"]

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


class TriageResult(StrictModel):
    """Output of the triage agent."""

    alert_id: str
    priority: Priority
    risk_level: RiskLevel
    hits: list[str] = Field(default_factory=list)
    external_dst: bool = False
    reasons: list[str] = Field(default_factory=list)


class Evidence(StrictModel):
    """One piece of context found by the retriever (KG / vector index)."""

    source: str  # e.g. "technique", "sigma_rule", "mitigation", "retriever"
    ref_id: str | None = None  # e.g. "T1059.001", "rule-1"
    text: str = Field(min_length=1)
    score: float | None = Field(default=None, ge=0)


class RiskAssessment(StrictModel):
    """Final judgement on the incident."""

    risk_level: RiskLevel
    verdict: Verdict
    confidence: float = Field(ge=0, le=1)
    rationale: str = Field(min_length=1)


class Action(StrictModel):
    """Contract 4: one action proposed by the response agent."""

    action_id: str = Field(min_length=1)
    type: ActionType
    target: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)
    justification: str = Field(min_length=1)
    risk_level: RiskLevel
    status: ActionStatus = "proposed"
    evidence_ids: list[str] = Field(default_factory=list)  # Source ids supporting the action (W5)
    rollback: str | None = None  # How to undo the action if it was a mistake (W5)

ResponseAction = Action  # name used in issue #8

RecommendationType = Literal["create_ticket", "reset_password_ticket", "quarantine_file", "no_action"]


class Recommendation(StrictModel):
    """Advice shown to the analyst, never executed by the sandbox (W5)."""

    type: RecommendationType
    justification: str = Field(min_length=1)
    target: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class AuditEvent(BaseModel):
    """One line of audit.jsonl. Extra fields allowed: log_event(event, **fields)."""

    model_config = ConfigDict(extra="allow")

    ts: datetime
    event: str = Field(min_length=1)


Trust = Literal["trusted", "untrusted"]


class Source(StrictModel):
    """One source of an investigation in Botaina's format (provenance as in contract 2).

    Her backend rejects the whole investigation for any other trust value, so the Literal
    makes a wrong value fail here first.
    """

    id: str = Field(min_length=1)
    type: str = Field(min_length=1)
    score: float = Field(ge=0, le=1)
    trust: Trust = "untrusted"


class Investigation(StrictModel):
    """What run_investigation(alert) returns to the web app."""

    incident_id: str = Field(min_length=1)
    alert_id: str
    status: InvestigationStatus = "closed"
    verdict: Verdict
    summary: str
    risk_level: RiskLevel
    hypotheses: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    proposed_actions: list[Action] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    explanation: str = ""
    sources: list[Source] = Field(default_factory=list)


class IncidentState(BaseModel):
    """Shared state passed between LangGraph nodes (replaces the W1 TypedDict)."""

    alert: Alert
    context: dict[str, Any] = Field(default_factory=dict)
    hypotheses: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    risk: RiskLevel = "unknown"
    verdict: Verdict | None = None
    proposed_actions: list[Action] = Field(default_factory=list)
    recommendations: list[Recommendation] = Field(default_factory=list)
    approvals: list[str] = Field(default_factory=list)
    audit_ids: list[str] = Field(default_factory=list)
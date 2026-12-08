from typing import Literal, TypedDict


class Alert(TypedDict):
    user: str
    failed_logins: int
    successful_login: bool


class IncidentState(TypedDict):
    alert: Alert
    context: dict[str, str]
    hypotheses: list[str]
    evidence: list[str]
    risk: Literal["unknown", "low", "medium", "high", "critical"]
    proposed_actions: list[str]
    approvals: list[str]
    audit_ids: list[str]
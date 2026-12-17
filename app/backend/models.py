from enum import Enum
from typing import Literal
from pydantic import BaseModel, Field

class ActionType(str, Enum):
    isolate_host = "isolate_host"
    block_ip = "block_ip"
    disable_account = "disable_account"
    # recommandations seules : jamais exécutées
    reset_password_ticket = "reset_password_ticket"
    quarantine_file = "quarantine_file"
    create_ticket = "create_ticket"
    no_action = "no_action"

class Status(str, Enum):
    proposed = "proposed"; validated = "validated"; rejected = "rejected"
    approved = "approved"; executed = "executed"

class Action(BaseModel):                      # contrat 4
    action_id: str
    type: ActionType
    target: str = ""                          # facultative pour create_ticket / no_action
    params: dict = {}
    justification: str
    risk_level: Literal["low", "medium", "high", "critical"]
    status: Status = Status.proposed

class Source(BaseModel):
    id: str = Field(max_length=200)
    type: str = Field(max_length=50)
    score: float = Field(ge=0, le=1)
    trust: Literal["trusted", "untrusted"]

class InvestigationOut(BaseModel):
    alert_id: str
    verdict: Literal["true_positive", "false_positive", "benign", "needs_review"]
    risk_score: int = Field(ge=0, le=100)
    explanation: str = Field(max_length=4000)
    sources: list[Source]
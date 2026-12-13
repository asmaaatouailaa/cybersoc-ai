from enum import Enum
from typing import Literal
from pydantic import BaseModel

class ActionType(str, Enum):
    isolate_host = "isolate_host"
    block_ip = "block_ip"
    disable_account = "disable_account"

class Status(str, Enum):
    proposed = "proposed"; validated = "validated"; rejected = "rejected"
    approved = "approved"; executed = "executed"

class Action(BaseModel):
    action_id: str
    type: ActionType
    target: str
    params: dict = {}
    justification: str
    risk_level: Literal["low", "medium", "high"]
    status: Status = Status.proposed
"""Alert ingestion for the live demo: POST /alerts adds an alert to the in-memory list.

Alert fields are attacker-controlled, so they are checked before they are stored: unknown keys are refused,
sizes are capped, IPs must be real IPs, the identifier has a fixed shape and the list has a size limit.
Labels (verdict, technique, severity...) are not accepted at all: the contract has no such field.
"""
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address

from pydantic import BaseModel, ConfigDict, Field

MAX_ALERTS = 500


class DuplicateAlert(Exception):
    pass


class TooManyAlerts(Exception):
    pass


class AlertIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,40}$")
    timestamp: datetime
    source: str = Field(min_length=1, max_length=50)
    rule_id: str = Field(min_length=1, max_length=80)
    rule_title: str = Field(min_length=1, max_length=200)
    host: str = Field(min_length=1, max_length=100)
    user: str | None = Field(default=None, max_length=100)
    src_ip: IPv4Address | IPv6Address | None = None
    dst_ip: IPv4Address | IPv6Address | None = None
    process: str | None = Field(default=None, max_length=260)
    command_line: str | None = Field(default=None, max_length=4000)
    raw_log: str | None = Field(default=None, max_length=8000)


def add_alert(alerts: list, payload: AlertIn) -> dict:
    """Validated alert -> appended to `alerts` (the app's list). Keys that are None are left out."""
    if any(a["alert_id"] == payload.alert_id for a in alerts):
        raise DuplicateAlert(payload.alert_id)
    if len(alerts) >= MAX_ALERTS:
        raise TooManyAlerts(len(alerts))
    data = payload.model_dump(mode="json")
    alert = {k: v for k, v in data.items() if v is not None}
    alerts.append(alert)
    return alert
from pathlib import Path

from dotenv import load_dotenv
from langfuse import get_client, observe

from schemas.incident import IncidentState


@observe()
def triage(alert):
    if alert["failed_logins"] >= 10:
        return "High priority: investigate repeated login failures."
    return "Low priority: review normally."


@observe()
def investigate(alert):
    if alert["failed_logins"] >= 10 and alert["successful_login"]:
        return "Possible account compromise: verify who logged in."
    return "More evidence is needed."


@observe(name="soc-alert-investigation")
def process_alert(state: IncidentState) -> IncidentState:
    alert = state["alert"]
    priority = triage(alert)
    finding = investigate(alert)

    return {
        **state,
        "context": {
            **state["context"],
            "triage_priority": priority,
            "investigation_finding": finding,
        },
        "evidence": [
            *state["evidence"],
            f"Failed logins reported: {alert['failed_logins']}",
            f"Successful login reported: {alert['successful_login']}",
        ],
    }


def main():
    env_path = Path(__file__).resolve().parent / ".env"
    load_dotenv(env_path)

    langfuse = get_client()

    state: IncidentState = {
        "alert": {
            "user": "admin",
            "failed_logins": 2,
            "successful_login": True,
        },
        "context": {},
        "hypotheses": [],
        "evidence": [],
        "risk": "unknown",
        "proposed_actions": [],
        "approvals": [],
        "audit_ids": [],
    }

    try:
        print("Received alert:", state["alert"])
        state = process_alert(state)
        print("Priority:", state["context"]["triage_priority"])
        print("Finding:", state["context"]["investigation_finding"])
        print("Evidence:", state["evidence"])
        print("Risk:", state["risk"])
    finally:
        langfuse.flush()


if __name__ == "__main__":
    main()
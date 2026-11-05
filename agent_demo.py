from pathlib import Path

from dotenv import load_dotenv
from langfuse import get_client, observe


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
def process_alert(alert):
    return {
        "priority": triage(alert),
        "finding": investigate(alert),
    }


def main():
    env_path = Path(__file__).resolve().parent / ".env"
    load_dotenv(env_path)

    langfuse = get_client()

    alert = {
        "user": "admin",
        "failed_logins": 2,
        "successful_login": True,
    }

    try:
        print("Received alert:", alert)
        result = process_alert(alert)
        print("Priority:", result["priority"])
        print("Finding:", result["finding"])
    finally:
        langfuse.flush()


if __name__ == "__main__":
    main()
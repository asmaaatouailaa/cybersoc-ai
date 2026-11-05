alert = {
    "user": "admin",
    "failed_logins": 2,
    "successful_login": True,
}

print("Received alert:")
print(alert)
def triage(alert):
    if alert["failed_logins"] >= 10:
        return "High priority: investigate repeated login failures."
    return "Low priority: review normally."


priority = triage(alert)
print(priority)

def investigate(alert):
    if alert["failed_logins"] >= 10 and alert["successful_login"]:
        return "Possible account compromise: verify who logged in."
    return "More evidence is needed."


finding = investigate(alert)
print(finding)
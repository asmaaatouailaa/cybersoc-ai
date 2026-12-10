import json

with open("data/raw/kev.json", encoding="utf-8") as f:
    data = json.load(f)

print("Keys:", list(data.keys()))
vulns = data["vulnerabilities"]
print("Number of vulnerabilities:", len(vulns))
print()
print(json.dumps(vulns[0], indent=2))
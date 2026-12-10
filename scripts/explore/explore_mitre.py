import json
from collections import Counter

with open("data/raw/enterprise-attack.json", encoding="utf-8") as f:
    bundle = json.load(f)

objects = bundle["objects"]
print("Total objects:", len(objects))
print()

counts = Counter(o["type"] for o in objects)
for type_name, n in counts.most_common():
    print(n, type_name)


print()
for o in objects:
    if o["type"] == "attack-pattern" and o.get("name") == "PowerShell":
        print("NAME:", o["name"])
        print("ID:", o["external_references"][0]["external_id"])
        print("DESCRIPTION:", o["description"][:300])
        break
import yaml
from pathlib import Path
from collections import Counter

rules = []
for path in Path("data/raw/sigma/rules").rglob("*.yml"):
    try:
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        if isinstance(rule, dict) and "detection" in rule:
            rule["_path"] = str(path)
            rules.append(rule)
    except Exception:
        pass  # skip files we cannot read

print("Number of rules:", len(rules))
print()

print("By severity level:")
for level, n in Counter(r.get("level") for r in rules).most_common():
    print("  ", n, level)

print()
techniques = Counter()
for r in rules:
    for tag in r.get("tags", []):
        if tag.startswith("attack.t"):
            techniques[tag] += 1
print("Rules with an ATT&CK technique tag:", sum(1 for r in rules if any(t.startswith("attack.t") for t in r.get("tags", []))))
print("Most covered techniques:")
for tag, n in techniques.most_common(5):
    print("  ", n, tag)

# Show one rule that detects PowerShell (T1059.001)
print()
for r in rules:
    if "attack.t1059.001" in r.get("tags", []):
        print("FILE:", r["_path"])
        print(yaml.dump(r, sort_keys=False, allow_unicode=True)[:1500])
        break
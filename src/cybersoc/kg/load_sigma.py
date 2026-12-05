import os
import re
import yaml
from pathlib import Path
from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()

NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", NEO4J_PASSWORD))

TECH_TAG = re.compile(r"attack\.t\d{4}(\.\d{3})?")

rows = []
links = []
for path in Path("data/raw/sigma/rules").rglob("*.yml"):
    try:
        with open(path, encoding="utf-8") as f:
            rule = yaml.safe_load(f)
    except Exception:
        continue
    if not isinstance(rule, dict) or "detection" not in rule or "id" not in rule:
        continue

    logsource = rule.get("logsource") or {}
    rule_id = str(rule["id"])
    rows.append({
        "rule_id": rule_id,
        "title": rule.get("title"),
        "description": rule.get("description") or "",
        "level": rule.get("level"),
        "status": rule.get("status"),
        "product": logsource.get("product"),
        "category": logsource.get("category"),
        "service": logsource.get("service"),
        "false_positives": [str(x) for x in (rule.get("falsepositives") or [])],
        "detection": yaml.dump(rule["detection"], sort_keys=False),
        "path": path.as_posix(),
    })
    for tag in rule.get("tags") or []:
        if isinstance(tag, str) and TECH_TAG.fullmatch(tag):
            links.append({"rule_id": rule_id, "attack_id": tag[7:].upper()})

with driver.session() as session:
    known = {r["id"] for r in session.run("MATCH (t:Technique) RETURN t.attack_id AS id")}

    session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (n:Rule) REQUIRE n.rule_id IS UNIQUE")
    session.run(
        """
        UNWIND $rows AS r
        MERGE (n:Rule {rule_id: r.rule_id})
        SET n.title = r.title, n.description = r.description, n.level = r.level,
            n.status = r.status, n.product = r.product, n.category = r.category,
            n.service = r.service, n.false_positives = r.false_positives,
            n.detection = r.detection, n.path = r.path, n.source = 'sigmahq'
        """,
        rows=rows,
    )
    print("Loaded", len(rows), "Rule nodes")

    good = [l for l in links if l["attack_id"] in known]
    session.run(
        """
        UNWIND $rows AS l
        MATCH (r:Rule {rule_id: l.rule_id})
        MATCH (t:Technique {attack_id: l.attack_id})
        MERGE (r)-[:DETECTS]->(t)
        """,
        rows=good,
    )
    print("Loaded", len(good), "DETECTS lines")

    unknown = sorted({l["attack_id"] for l in links if l["attack_id"] not in known})
    print("Tags with no matching Technique:", len(unknown))
    print("First ones:", unknown[:15])

driver.close()
print("Done")
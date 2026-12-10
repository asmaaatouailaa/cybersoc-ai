import json
import os
from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()

NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", NEO4J_PASSWORD))

with open("data/raw/enterprise-attack.json", encoding="utf-8") as f:
    objects = json.load(f)["objects"]

# MITRE's type names -> our names
LABELS = {
    "attack-pattern": "Technique",
    "intrusion-set": "Group",
    "malware": "Software",
    "tool": "Software",
    "course-of-action": "Mitigation",
    "x-mitre-tactic": "Tactic",
}

def attack_id(o):
    """Return the human ID like T1059.001 or G0016."""
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

def is_active(o):
    """Skip objects MITRE has revoked or deprecated."""
    return not o.get("revoked", False) and not o.get("x_mitre_deprecated", False)

# Group the rows by label
rows_by_label = {}
for o in objects:
    label = LABELS.get(o["type"])
    if label is None or not is_active(o):
        continue
    row = {
        "stix_id": o["id"],
        "attack_id": attack_id(o),
        "name": o.get("name"),
        "description": o.get("description", ""),
        "is_subtechnique": o.get("x_mitre_is_subtechnique", False),
    }
    rows_by_label.setdefault(label, []).append(row)

with driver.session() as session:
    # 1. Clean slate: removes our APT29 test data (fine, it was only a test)
    session.run("MATCH (n) DETACH DELETE n")

    for label, rows in rows_by_label.items():
        # 2. Every node must have a unique stix_id
        session.run(f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{label}) REQUIRE n.stix_id IS UNIQUE")
        # 3. Load all rows of this type in one go
        session.run(
            f"""
            UNWIND $rows AS r
            MERGE (n:{label} {{stix_id: r.stix_id}})
            SET n.attack_id = r.attack_id,
                n.name = r.name,
                n.description = r.description,
                n.is_subtechnique = r.is_subtechnique,
                n.source = 'mitre-attack'
            """,
            rows=rows,
        )
        print("Loaded", len(rows), label)

driver.close()
print("Done")
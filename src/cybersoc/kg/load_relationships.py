import json
import os
from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()

NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", NEO4J_PASSWORD))

with open("data/raw/enterprise-attack.json", encoding="utf-8") as f:
    objects = json.load(f)["objects"]

LABELS = {
    "attack-pattern": "Technique",
    "intrusion-set": "Group",
    "malware": "Software",
    "tool": "Software",
    "course-of-action": "Mitigation",
    "x-mitre-tactic": "Tactic",
}

REL_NAMES = {
    "uses": "USES",
    "mitigates": "MITIGATES",
    "subtechnique-of": "SUBTECHNIQUE_OF",
}

def is_active(o):
    return not o.get("revoked", False) and not o.get("x_mitre_deprecated", False)

# Which label does each object have? (only the ones we loaded as nodes)
label_of = {
    o["id"]: LABELS[o["type"]]
    for o in objects
    if o["type"] in LABELS and is_active(o)
}

# Collect lines, grouped by (start label, line name, end label)
groups = {}

for o in objects:
    if o["type"] != "relationship" or not is_active(o):
        continue
    rel = REL_NAMES.get(o["relationship_type"])
    if rel is None:
        continue
    s, t = o["source_ref"], o["target_ref"]
    if s not in label_of or t not in label_of:
        continue  # one end is something we did not load (e.g. a campaign)
    groups.setdefault((label_of[s], rel, label_of[t]), []).append({"s": s, "t": t})

# Technique -> Tactic links are hidden inside each technique ("kill chain phases")
tactic_by_shortname = {
    o["x_mitre_shortname"]: o["id"]
    for o in objects
    if o["type"] == "x-mitre-tactic" and is_active(o)
}
for o in objects:
    if o["type"] == "attack-pattern" and o["id"] in label_of:
        for phase in o.get("kill_chain_phases", []):
            if phase["kill_chain_name"] == "mitre-attack" and phase["phase_name"] in tactic_by_shortname:
                groups.setdefault(("Technique", "PART_OF", "Tactic"), []).append(
                    {"s": o["id"], "t": tactic_by_shortname[phase["phase_name"]]}
                )

with driver.session() as session:
    for (src, rel, tgt), rows in groups.items():
        session.run(
            f"""
            UNWIND $rows AS r
            MATCH (a:{src} {{stix_id: r.s}})
            MATCH (b:{tgt} {{stix_id: r.t}})
            MERGE (a)-[:{rel}]->(b)
            """,
            rows=rows,
        )
        print(f"Loaded {len(rows):5d}  ({src})-[:{rel}]->({tgt})")

driver.close()
print("Done")
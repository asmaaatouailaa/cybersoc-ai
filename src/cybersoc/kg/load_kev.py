import json
import os
from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()

NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", NEO4J_PASSWORD))

with open("data/raw/kev.json", encoding="utf-8") as f:
    vulns = json.load(f)["vulnerabilities"]

rows = [
    {
        "cve_id": v["cveID"],
        "name": v.get("vulnerabilityName"),
        "description": v.get("shortDescription"),
        "vendor": v.get("vendorProject"),
        "product": v.get("product"),
        "date_added": v.get("dateAdded"),
        "required_action": v.get("requiredAction"),
        "ransomware": v.get("knownRansomwareCampaignUse"),
        "cwes": v.get("cwes", []),
    }
    for v in vulns
]

with driver.session() as session:
    session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (n:CVE) REQUIRE n.cve_id IS UNIQUE")
    session.run(
        """
        UNWIND $rows AS r
        MERGE (c:CVE {cve_id: r.cve_id})
        SET c.name = r.name,
            c.description = r.description,
            c.vendor = r.vendor,
            c.product = r.product,
            c.date_added = r.date_added,
            c.required_action = r.required_action,
            c.ransomware = r.ransomware,
            c.cwes = r.cwes,
            c.in_kev = true,
            c.source = 'cisa-kev'
        """,
        rows=rows,
    )
    print("Loaded", len(rows), "CVE")

driver.close()
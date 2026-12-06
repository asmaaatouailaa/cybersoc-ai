import os
import xml.etree.ElementTree as ET
from neo4j import GraphDatabase
from dotenv import load_dotenv
load_dotenv()


NEO4J_PASSWORD = os.environ["NEO4J_PASSWORD"]
driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", NEO4J_PASSWORD))

root = ET.parse("data/raw/cwec_v4.20.xml").getroot()

nodes = []
edges = set()   # a set removes the duplicate "ChildOf" lines we saw

for w in root.findall(".//{*}Weakness"):
    cwe_id = "CWE-" + w.get("ID")
    desc = w.find("{*}Description")
    nodes.append({
        "cwe_id": cwe_id,
        "name": w.get("Name"),
        "description": desc.text if desc is not None else "",
        "status": w.get("Status"),
        "abstraction": w.get("Abstraction"),
    })
    for rel in w.findall(".//{*}Related_Weakness"):
        if rel.get("Nature") == "ChildOf":
            edges.add((cwe_id, "CWE-" + rel.get("CWE_ID")))

edge_rows = [{"child": c, "parent": p} for c, p in edges]

with driver.session() as session:
    session.run("CREATE CONSTRAINT IF NOT EXISTS FOR (n:CWE) REQUIRE n.cwe_id IS UNIQUE")

    # 1. The CWE dots
    session.run(
        """
        UNWIND $rows AS r
        MERGE (w:CWE {cwe_id: r.cwe_id})
        SET w.name = r.name,
            w.description = r.description,
            w.status = r.status,
            w.abstraction = r.abstraction,
            w.source = 'mitre-cwe'
        """,
        rows=nodes,
    )
    print("Loaded", len(nodes), "CWE nodes")

    # 2. CWE -> parent CWE
    session.run(
        """
        UNWIND $rows AS e
        MATCH (a:CWE {cwe_id: e.child})
        MATCH (b:CWE {cwe_id: e.parent})
        MERGE (a)-[:CHILD_OF]->(b)
        """,
        rows=edge_rows,
    )
    print("Loaded", len(edge_rows), "CHILD_OF lines")

    # 3. CVE -> its weakness, using the 'cwes' list we saved on each CVE
    session.run(
        """
        MATCH (c:CVE)
        UNWIND c.cwes AS cwe_id
        MATCH (w:CWE {cwe_id: cwe_id})
        MERGE (c)-[:HAS_WEAKNESS]->(w)
        """
    )
    linked = session.run("MATCH (:CVE)-[r:HAS_WEAKNESS]->(:CWE) RETURN count(r) AS n").single()["n"]
    print("Loaded", linked, "HAS_WEAKNESS lines")

driver.close()
print("Done")
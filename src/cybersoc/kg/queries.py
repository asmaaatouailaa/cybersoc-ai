import os
from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv()

TEMPLATES = {
    "technique_by_id": "MATCH (t:Technique {attack_id:$attack_id}) RETURN t.attack_id AS id, t.name AS name, t.description AS description",
    "groups_using_technique": "MATCH (g:Group)-[:USES]->(t:Technique {attack_id:$attack_id}) RETURN g.name AS group ORDER BY group LIMIT 25",
    "techniques_used_by_group": "MATCH (g:Group)-[:USES]->(t:Technique) WHERE toLower(g.name)=toLower($group) RETURN t.attack_id AS id, t.name AS name ORDER BY id",
    "software_using_technique": "MATCH (s:Software)-[:USES]->(t:Technique {attack_id:$attack_id}) RETURN s.name AS software ORDER BY software LIMIT 25",
    "mitigations_for_technique": "MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique {attack_id:$attack_id}) RETURN m.attack_id AS id, m.name AS name",
    "tactics_of_technique": "MATCH (t:Technique {attack_id:$attack_id})-[:PART_OF]->(ta:Tactic) RETURN ta.name AS tactic",
    "subtechniques_of": "MATCH (s:Technique)-[:SUBTECHNIQUE_OF]->(t:Technique {attack_id:$attack_id}) RETURN s.attack_id AS id, s.name AS name ORDER BY id",
    "rules_detecting_technique": "MATCH (r:Rule)-[:DETECTS]->(t:Technique {attack_id:$attack_id}) RETURN r.title AS rule, r.level AS level, r.product AS product LIMIT 25",
    "detection_gaps_for_group": "MATCH (g:Group)-[:USES]->(t:Technique) WHERE toLower(g.name)=toLower($group) AND NOT (t)<-[:DETECTS]-(:Rule) RETURN t.attack_id AS id, t.name AS name ORDER BY id",
    "mitigations_for_group": "MATCH (g:Group)-[:USES]->(t:Technique)<-[:MITIGATES]-(m:Mitigation) WHERE toLower(g.name)=toLower($group) RETURN m.attack_id AS id, m.name AS name, count(DISTINCT t) AS techniques_covered ORDER BY techniques_covered DESC LIMIT 15",
    "cve_with_weakness": "MATCH (c:CVE {cve_id:$cve_id}) OPTIONAL MATCH (c)-[:HAS_WEAKNESS]->(w:CWE) RETURN c.cve_id AS cve, c.name AS name, c.vendor AS vendor, c.product AS product, c.ransomware AS ransomware, collect(w.cwe_id + ' ' + w.name) AS weaknesses",
    "cves_by_cwe": "MATCH (c:CVE)-[:HAS_WEAKNESS]->(:CWE {cwe_id:$cwe_id}) RETURN c.cve_id AS cve, c.name AS name, c.vendor AS vendor LIMIT 25",
    "cwe_ancestors": "MATCH p=(w:CWE {cwe_id:$cwe_id})-[:CHILD_OF*1..4]->(a:CWE) RETURN a.cwe_id AS id, a.name AS name, length(p) AS distance ORDER BY distance",
    "cves_by_vendor": "MATCH (c:CVE) WHERE toLower(c.vendor)=toLower($vendor) RETURN c.cve_id AS cve, c.name AS name, c.ransomware AS ransomware ORDER BY c.date_added DESC LIMIT 25",
    "shared_techniques": "MATCH (a:Group)-[:USES]->(t:Technique)<-[:USES]-(b:Group) WHERE toLower(a.name)=toLower($group_a) AND toLower(b.name)=toLower($group_b) RETURN t.attack_id AS id, t.name AS name ORDER BY id",
}

_driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", os.environ["NEO4J_PASSWORD"]))


def run_template(name: str, **params):
    if name not in TEMPLATES:
        raise ValueError(f"Unknown template: {name}")
    with _driver.session() as session:
        return [record.data() for record in session.run(TEMPLATES[name], params)]


if __name__ == "__main__":
    print(run_template("techniques_used_by_group", group="APT29")[:5])
    print(run_template("mitigations_for_technique", attack_id="T1059.001"))
    print(run_template("cve_with_weakness", cve_id="CVE-2026-48356"))
    print(run_template("cwe_ancestors", cwe_id="CWE-434"))
    print(run_template("detection_gaps_for_group", group="APT29")[:5])
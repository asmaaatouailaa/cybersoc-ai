import xml.etree.ElementTree as ET

tree = ET.parse("data/raw/cwec_v4.20.xml")
root = tree.getroot()

print("Root:", root.tag)
print("Main sections:")
for child in root:
    print("  ", child.tag.split("}")[-1], "->", len(child), "items")

weaknesses = root.findall(".//{*}Weakness")
print()
print("Weaknesses:", len(weaknesses))

# Look at one weakness in detail: CWE-434 (the Adobe bug we saw earlier)
for w in weaknesses:
    if w.get("ID") == "434":
        print()
        print("ID:", w.get("ID"))
        print("NAME:", w.get("Name"))
        print("STATUS:", w.get("Status"))
        desc = w.find("{*}Description")
        print("DESCRIPTION:", desc.text if desc is not None else None)
        print("RELATED:")
        for rel in w.findall(".//{*}Related_Weakness"):
            print("  ", rel.get("Nature"), "CWE-" + rel.get("CWE_ID"))
        break
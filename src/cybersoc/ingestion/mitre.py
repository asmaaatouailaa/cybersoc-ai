import json
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PATH = Path("data/raw/enterprise-attack.json")

@dataclass
class Technique:
    attack_id: str
    name: str
    description: str
    tactics: list = field(default_factory=list)
    is_subtechnique: bool = False

def _attack_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

def load_techniques(path=DEFAULT_PATH):
    objects = json.load(open(path, encoding="utf-8"))["objects"]
    out = []
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        attack_id = _attack_id(o)
        if not attack_id:
            continue
        out.append(Technique(
            attack_id=attack_id,
            name=o["name"],
            description=o.get("description", ""),
            tactics=[p["phase_name"] for p in o.get("kill_chain_phases", [])],
            is_subtechnique=o.get("x_mitre_is_subtechnique", False),
        ))
    return out

if __name__ == "__main__":
    techs = load_techniques()
    subs = sum(t.is_subtechnique for t in techs)
    print(f"{len(techs)} techniques ({subs} sub-techniques)")
    print(techs[0])
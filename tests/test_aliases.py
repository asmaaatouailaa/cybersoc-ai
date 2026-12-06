"""Run: python tests/test_aliases.py"""
import sys
sys.path.insert(0, "scripts/rag")
import make_technique_aliases as M

def ap(i, tid, **kw):
    return {"type": "attack-pattern", "id": f"attack-pattern--{i}", "external_references": [{"source_name": "mitre-attack", "external_id": tid}], **kw}
def rv(a, b):
    return {"type": "relationship", "id": f"relationship--{a}-{b}", "relationship_type": "revoked-by", "source_ref": f"attack-pattern--{a}", "target_ref": f"attack-pattern--{b}"}
objs = [ap(1, "T1086", revoked=True), ap(2, "T1059.001"), ap(3, "T1562.001", revoked=True), ap(4, "T1685", revoked=True), ap(5, "T1700"),
        ap(6, "T1111"), rv(1, 2), rv(3, 4), rv(4, 5)]
al = M.build_aliases(objs)
assert al == {"T1086": "T1059.001", "T1562.001": "T1700", "T1685": "T1700"}, al      # chains are followed to the end
print("alias tests passed")
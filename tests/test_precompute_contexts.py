"""Run: python tests/test_precompute_contexts.py"""
import sys
sys.path.insert(0, "src"); sys.path.insert(0, "scripts/eval")
import precompute_contexts as P

class Fake:
    by_id = {"rule-1": {"meta": {"techniques": ["T1003.001"]}}}
    def retrieve(self, q, mode, k):
        if mode == "none":
            return {"context": "", "sources": [], "latency_ms": 0.0}
        src = [{"id": "rule-1", "type": "sigma_rule", "score": 1.0}] if "lsass" in q else \
              [{"id": "T1059", "type": "technique", "score": 1.0}]
        return {"context": "[1] ctx", "sources": src, "latency_ms": 1.0}

rows = [
 {"id": "CS-1", "raw_log": "EventID=10\nTargetImage=lsass.exe", "verdict": "true_positive", "mitre_technique": "T1003.001", "split": "test"},
 {"id": "CS-2", "raw_log": "powershell   -enc", "verdict": "true_positive", "mitre_technique": "T1059.001", "split": "val"},
 {"id": "CS-3", "raw_log": "chrome update", "verdict": "benign", "mitre_technique": "NONE", "split": "test"},
]
assert P.make_query(rows[1], 1500) == "powershell -enc"            # no Sysmon fields -> whole log, whitespace collapsed
assert len(P.make_query({"raw_log": "a" * 5000}, 1500)) == 1500
assert P.make_query(rows[1], 1500, "raw") == "powershell -enc"
log2 = (r'EventID=1 Provider=Microsoft-Windows-Sysmon CommandLine="C:\Windows\system32\rundll32.exe" zipfldr.dll,RouteTheCall shell:::{769f} '
        r'Company=Microsoft Corporation CurrentDirectory=C:\Windows\system32\ Description=Windows host process (Rundll32) FileVersion=10.0.X.X '
        r'Hashes=MD5=C73BA51880F5A7FB20C84185A23212EF Image=C:\Windows\System32\rundll32.exe IntegrityLevel=Medium LogonId=0x355bf '
        r'ParentCommandLine=C:\Windows\Explorer.EXE ParentImage=C:\Windows\explorer.exe ParentProcessId=10867 ProcessId=9795 '
        r'Product=Microsoft Windows Operating System TerminalSessionId=1 User=CORP\tnguyen')
q = P.make_query({"raw_log": log2}, 1500)
assert q.startswith("Sysmon process creation.") and "rundll32.exe" in q and "zipfldr.dll,RouteTheCall" in q, q
assert "explorer.exe" in q and "Windows host process (Rundll32)" in q, q
for noise in ("LogonId", "Hashes", "MD5", "ProcessId", "TerminalSessionId", "Provider", "CORP", "IntegrityLevel"):
    assert noise not in q, (noise, q)
q = P.make_query({"raw_log": r"EventID=11 Provider=Microsoft-Windows-Sysmon Image=C:\a\b.exe ProcessId=5 TargetFilename=C:\a\setup.exe"}, 1500)
assert q == r"Sysmon file created. process: C:\a\b.exe. file: C:\a\setup.exe", q
assert P.make_query({"raw_log": log2}, 40).__len__() == 40
ctx = P.build_contexts(Fake(), rows, ("none", "hybrid"), 5)
assert len(ctx) == 6 and all(set(c) >= {"alert_id", "mode", "context", "sources", "latency_ms"} for c in ctx)
assert [c["context"] for c in ctx if c["mode"] == "none"] == ["", "", ""]
st = P.context_recall(Fake(), rows, ctx)
assert st[("hybrid", "all")] == [2, 1, 2], st[("hybrid", "all")]    # CS-1 exact via rule tag; CS-2 only the family T1059
assert st[("none", "all")] == [2, 0, 0]
assert ("hybrid", "test") in st and st[("hybrid", "test")][0] == 1   # benign alert not counted
assert "| hybrid | all | 2 | 0.50 | 1.00 |" in P.to_markdown(st, ("none", "hybrid"), 5)
print("precompute tests passed")
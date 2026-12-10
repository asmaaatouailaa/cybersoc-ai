"""Tracing tests (W3 #12): Langfuse tracing must never break the graph.

Script-style like the other tests: run with `python tests/test_tracing.py`.
No Langfuse server or keys needed (CI-safe).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # project root
os.environ["CYBERSOC_TRACING"] = "0"  # force tracing off, as in CI

from agents.graph import _config, _run_config, run_investigation  # noqa: E402
from agents.tracing import add_tracing, tracing_enabled  # noqa: E402

passed = 0

# 1. Tracing disabled -> tracing_enabled() is False
assert tracing_enabled() is False
passed += 1

# 2. Disabled -> config returned unchanged (no callbacks added)
cfg = {"configurable": {"thread_id": "INC-test"}}
assert add_tracing(cfg, "INC-test") == cfg
passed += 1

# 3. _run_config keeps the same thread_id as _config (checkpoint still found on resume)
assert _run_config("INC-x")["configurable"] == _config("INC-x")["configurable"]
passed += 1

# 4. The graph still runs end to end with tracing off
demo = {
    "alert_id": "A-T01", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}
inv = run_investigation(demo)
assert inv.alert_id == "A-T01"
passed += 1

print(f"tracing tests passed ({passed}/4)")

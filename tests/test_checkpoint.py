"""W5 (issue #20): a pending approval survives a restart thanks to the SQLite checkpointer.

Runnable as a script, like the CI: python tests/test_checkpoint.py
No model and no network: keyword triage + offline retriever (W2 rules in the response node).
"""

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, as in CI

from agents import graph

DEMO = {
    "alert_id": "A-CKPT-1", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
    "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
    "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
    "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...",
}


def _restart(db_path: str) -> None:
    """Simulate a server restart: drop the cached checkpointer and open the file again."""
    graph.get_checkpointer().conn.close()
    graph.get_checkpointer.cache_clear()
    os.environ[graph.CHECKPOINT_DB_ENV] = db_path


def test_resume_after_restart(db_path: str) -> None:
    os.environ[graph.CHECKPOINT_DB_ENV] = db_path
    graph.get_checkpointer.cache_clear()

    paused = graph.run_investigation(DEMO)
    assert paused.status == "awaiting_approval", paused.status
    assert paused.proposed_actions, "the demo alert should propose at least one action"
    for action in paused.proposed_actions:
        assert action.status == "proposed"
        assert action.rollback, f"{action.action_id} has no rollback plan"
    assert Path(db_path).is_file(), "the checkpoint was not written to disk"

    _restart(db_path)

    first = paused.proposed_actions[0].action_id
    done = graph.resume_investigation(paused.incident_id, {first: "approved"})
    assert done.status == "closed", done.status
    statuses = {a.action_id: a.status for a in done.proposed_actions}
    assert statuses[first] == "approved", statuses
    assert all(s == "rejected" for i, s in statuses.items() if i != first), statuses  # safe default


def test_unknown_incident_after_restart(db_path: str) -> None:
    _restart(db_path)
    try:
        graph.resume_investigation("INC-doesnotexist", {})
    except ValueError:
        return
    raise AssertionError("resuming an unknown incident must fail")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        db = str(Path(tmp) / "checkpoints.sqlite")
        test_resume_after_restart(db)
        test_unknown_incident_after_restart(db)
        graph.get_checkpointer().conn.close()
        graph.get_checkpointer.cache_clear()
    print("test_checkpoint: OK")

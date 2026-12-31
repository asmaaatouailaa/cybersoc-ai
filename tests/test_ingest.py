"""Tests for alert ingestion (no web server needed). Run:  python tests/test_ingest.py"""
import sys

sys.path.insert(0, "app/backend")
from pydantic import ValidationError

import ingest
from ingest import AlertIn, DuplicateAlert, TooManyAlerts, add_alert

OK = {"alert_id": "CS-0001", "timestamp": "2026-12-29T20:00:00Z", "source": "sysmon", "rule_id": "dataset",
      "rule_title": "Sysmon: process creation", "host": "WS-099", "user": "jdoe", "src_ip": "10.0.0.9",
      "dst_ip": "93.184.216.34", "process": "powershell.exe", "command_line": "powershell -nop", "raw_log": "x"}


def refused(**change):
    try:
        AlertIn(**{**OK, **change})
    except ValidationError:
        return True
    return False


def test_valid_alert_is_stored():
    alerts = []
    a = add_alert(alerts, AlertIn(**OK))
    assert alerts == [a] and a["alert_id"] == "CS-0001" and a["dst_ip"] == "93.184.216.34"
    assert a["timestamp"].startswith("2026-12-29T20:00:00")


def test_none_keys_are_left_out():
    alerts = []
    minimal = {k: OK[k] for k in ("alert_id", "timestamp", "source", "rule_id", "rule_title", "host")}
    a = add_alert(alerts, AlertIn(**minimal))
    assert set(a) == set(minimal)


def test_bad_input_is_refused():
    assert refused(alert_id="../etc/passwd") and refused(alert_id="") and refused(alert_id="a" * 41)
    assert refused(src_ip="not-an-ip") and refused(dst_ip="999.1.1.1")
    assert refused(command_line="x" * 4001) and refused(raw_log="x" * 8001) and refused(host="")
    assert refused(timestamp="yesterday")
    for label in ("verdict", "mitre_technique", "severity", "label"):          # labels are not part of the contract
        assert refused(**{label: "true_positive"}), label
    assert not refused(command_line="x" * 4000)


def test_duplicate_and_limit():
    alerts = []
    add_alert(alerts, AlertIn(**OK))
    try:
        add_alert(alerts, AlertIn(**OK))
        raise AssertionError("duplicate must be refused")
    except DuplicateAlert:
        pass
    full = [{"alert_id": f"X-{i}"} for i in range(ingest.MAX_ALERTS)]
    try:
        add_alert(full, AlertIn(**OK))
        raise AssertionError("limit must be enforced")
    except TooManyAlerts:
        pass


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
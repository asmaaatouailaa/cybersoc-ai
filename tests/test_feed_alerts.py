"""Tests for the live feed: mapping, selection, and a full run against a fake server. Run: python tests/test_feed_alerts.py"""
import json, sys, threading, tempfile, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone

sys.path.insert(0, "scripts")
sys.path.insert(0, "app/backend")
import feed_alerts as f
from ingest import AlertIn

ROWS = [{"id": f"CS-{i:04d}", "split": "val", "verdict": v, "mitre_technique": t, "severity": "high",
         "recommended_action": "isolate_host", "group_id": "g1", "source": "sysmon", "host": "WS-9",
         "user": "jdoe", "src_ip": "10.0.0.5", "dst_ip": "bogus", "process": "powershell.exe",
         "command_line": "powershell -nop", "raw_log": "EventID=1 Image=x"}
        for i, (v, t) in enumerate([("true_positive", "T1059.001")] * 8 + [("false_positive", "NONE")] * 3 + [("benign", "NONE")] * 3)]


def test_payload_has_no_label_and_is_valid():
    p = f.to_payload(ROWS[0], now=datetime(2026, 12, 29, 20, 0, tzinfo=timezone.utc))
    for secret in ("verdict", "mitre_technique", "severity", "recommended_action", "group_id", "split", "id"):
        assert secret not in p, secret
    assert p["rule_title"] == "Sysmon: process creation" and p["timestamp"] == "2026-12-29T20:00:00Z"
    assert "dst_ip" not in p and p["src_ip"] == "10.0.0.5"                 # an invalid IP is dropped, not sent
    AlertIn(**p)                                                            # the backend accepts it


def test_payload_caps_and_defaults():
    p = f.to_payload({"id": "CS-1", "command_line": "x" * 9000, "raw_log": "no event id here"})
    assert len(p["command_line"]) == 4000 and p["host"] == "unknown-host" and p["rule_title"] == "Sysmon alert"
    AlertIn(**p)


def test_pick():
    chosen = f.pick(ROWS, 5, seed=1)
    assert len(chosen) == 5 and sum(r["verdict"] == "true_positive" for r in chosen) == 3
    assert [r["id"] for r in f.pick(ROWS, 5, seed=1)] == [r["id"] for r in chosen]          # same seed, same alerts
    assert [r["id"] for r in f.pick(ROWS, 0, ids=["CS-0003", "CS-0001", "nope"])] == ["CS-0003", "CS-0001"]


SEEN = []


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path == "/login":
            assert "username=admin1" in body and "password=pw" in body
            out = {"access_token": "tok"}
        else:
            assert self.headers["Authorization"] == "Bearer tok"
            SEEN.append((self.path, json.loads(body)))
            out = {"investigation": {"verdict": "needs_review", "risk_level": "high"}, "actions": []}
        data = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)


def test_full_run_against_fake_server():
    srv = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "rows.jsonl")
        open(path, "w").write("\n".join(json.dumps(r) for r in ROWS))
        sys.argv = ["feed", "--data", path, "--n", "3", "--every", "0", "--api", f"http://127.0.0.1:{srv.server_port}",
                    "--password", "pw", "--investigate"]
        f.main()
    srv.shutdown()
    posts = [b for p, b in SEEN if p == "/alerts"]
    assert len(posts) == 3 and sum(p.endswith("/investigate") for p, _ in SEEN) == 3
    assert all("verdict" not in b and "mitre_technique" not in b for b in posts)


def test_test_split_refused():
    sys.argv = ["feed", "--split", "test", "--dry-run"]
    try:
        f.main()
    except SystemExit as e:
        assert "test split" in str(e)
        return
    raise AssertionError("test split must be refused")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)
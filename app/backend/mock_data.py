ALERTS = [
  {"alert_id": "A-001", "timestamp": "2026-12-01T10:02:11Z", "source": "sigma",
   "rule_id": "r-123", "rule_title": "Suspicious PowerShell EncodedCommand",
   "host": "WS-014", "user": "jdoe", "src_ip": "10.0.0.14", "dst_ip": "185.220.101.5",
   "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA...", "raw_log": "..."},
  {"alert_id": "A-002", "timestamp": "2026-12-01T10:15:40Z", "source": "synthétique",
   "rule_id": "r-045", "rule_title": "Admin tool executed",
   "host": "SRV-02", "user": "backup", "src_ip": "10.0.0.2", "dst_ip": "10.0.0.9",
   "process": "psexec.exe", "command_line": "psexec SRV-09 ...", "raw_log": "..."},
]
KG = {"A-001": {"nodes": [{"id": "A-001", "label": "Alert"}, {"id": "T1059.001", "label": "Technique"},
                           {"id": "WS-014", "label": "Host"}],
                "edges": [{"from": "A-001", "to": "T1059.001"}, {"from": "A-001", "to": "WS-014"}]}}
ACTIONS = [{"action_id": "ACT-1", "type": "isolate_host", "target": "WS-014", "params": {},
            "justification": "PowerShell encodé vers IP externe", "risk_level": "high", "status": "proposed"}]
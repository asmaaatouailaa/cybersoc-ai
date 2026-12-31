"""Tests of scripts/eval/analyze_e3.py. Run: python tests/test_analyze_e3.py"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "eval"))
import analyze_e3 as a  # noqa: E402


def test_stats():
    lo, hi = a.wilson(30, 60)
    assert abs(lo - 0.377) < 0.002 and abs(hi - 0.623) < 0.002
    assert abs(a.mcnemar_exact(10, 2) - 0.0386) < 0.0005
    assert a.mcnemar_exact(0, 0) == 1.0 and a.mcnemar_exact(5, 5) == 1.0
    g = ["true_positive", "true_positive", "benign", "false_positive"]
    assert a.f1_macro(g, g) == 1.0
    assert abs(a.f1_macro(g, ["true_positive"] * 4) - (2 * 2 / 6) / 3) < 1e-9  # only the tp class scores 0.667


def test_in_text():
    assert a.in_text("T1059.001", "[1] (technique T1059.001) PowerShell", True)
    assert not a.in_text("T1059", "x T1059.001 y", True)       # parent is not matched by a sub-technique
    assert a.in_text("T1059", "x T1059.001 y", False)          # but the family is
    assert not a.in_text("T1059.001", "T10590", True) and not a.in_text("NONE", "NONE", True)


def test_report():
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        rows, ctx = [], []
        for i in range(1, 41):
            verdict = ["true_positive", "false_positive", "benign", "true_positive"][i % 4]
            tech = "T1059.001" if verdict == "true_positive" else "NONE"
            rows.append({"id": "CS-%04d" % i, "split": "val", "verdict": verdict, "mitre_technique": tech})
            for m in a.MODES:
                ctx.append({"alert_id": "CS-%04d" % i, "mode": m,
                            "context": "" if m == "none" else ("[1] (technique T1059.001) x" if i % 2 else "[1] (technique T1003) y")})
        (tmp / "d.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
        (tmp / "c.jsonl").write_text("\n".join(json.dumps(r) for r in ctx), encoding="utf-8")
        for m in a.MODES:
            with open(tmp / ("predictions_%s_val.jsonl" % m), "w", encoding="utf-8") as f:
                for r in rows:
                    good = (m != "none") or r["verdict"] != "benign"
                    v = r["verdict"] if good else "true_positive"
                    t_ans = r["mitre_technique"] if (m == "vector" and r["verdict"] == "true_positive") else "T1003"
                    f.write(json.dumps({"alert_id": r["id"], "mode": m, "verdict": v, "technique": t_ans}) + "\n")
        args = a.parse_args(["--split", "val", "--dir", str(tmp), "--dataset", str(tmp / "d.jsonl"),
                             "--contexts", str(tmp / "c.jsonl"), "--aliases", str(tmp / "none.json")])
        a.analyse(args)
        report = (tmp / "e3_report_val.md").read_text(encoding="utf-8")
        assert "## 1. Verdict quality" in report and "## 4." in report and "McNemar" in report
        assert (tmp / "e3_overall_val.csv").exists()
        # none mislabels every benign as true_positive (10 of 40) so vector (all right) must win 10 pairs
        assert "| vector | 0 | 10 |" in report, report


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok", name)
    print("all passed")
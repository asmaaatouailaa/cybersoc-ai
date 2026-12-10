"""Checks for agents/slm_prompt.py (W4). Run: python tests/test_slm_prompt.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # project root, for script-style runs (CI)
import ast

from agents.slm_prompt import (
    ACTIONS,
    INPUT_FIELDS,
    MAX_CHARS,
    PROMPT,
    ROOT,
    SEVERITIES,
    VERDICTS,
    build_prompt,
    parse_answer,
)


def lina_constant(name):
    """Read a constant from slm/eval_harness_v5.py without importing it."""
    tree = ast.parse((ROOT / "slm" / "eval_harness_v5.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in eval_harness_v5.py")


def test_prompt_is_identical_to_lina():
    assert PROMPT == lina_constant("PROMPT")
    assert INPUT_FIELDS == lina_constant("INPUT_FIELDS")
    assert VERDICTS == lina_constant("VERDICTS")
    assert SEVERITIES == lina_constant("SEVERITIES")


def test_build_prompt_matches_training_setup():
    alert = {"id": "A-1", "host": "WS-01", "raw_log": "x" * 5000,
             "verdict": "true_positive", "mitre_technique": "T1059"}
    prompt = build_prompt(alert)
    assert "x" * MAX_CHARS in prompt and "x" * (MAX_CHARS + 1) not in prompt
    assert '"verdict": "true_positive"' not in prompt  # labels never reach the model
    assert '"id"' not in prompt
    assert "Examples from the training set" not in prompt  # no few-shot
    assert '"evidence"' not in prompt  # no reasoning key
    assert str(list(ACTIONS)) in prompt
    assert "{guide}" not in prompt and "{alert}" not in prompt


def test_parse_answer_normalises():
    good = parse_answer('{"verdict": "TRUE_POSITIVE", "severity": "High", '
                        '"mitre_technique": "t1059.001", "recommended_action": "isolate_host"}')
    assert good == {"verdict": "true_positive", "severity": "high",
                    "mitre_technique": "T1059.001", "recommended_action": "isolate_host"}
    assert parse_answer("not json") is None
    assert parse_answer('{"verdict": "maybe"}') is None
    odd = parse_answer('{"verdict": "benign", "mitre_technique": "T99999", '
                       '"recommended_action": "format_disk"}')
    assert odd["mitre_technique"] == "NONE" and odd["recommended_action"] is None


if __name__ == "__main__":
    for name, func in list(globals().items()):
        if name.startswith("test_"):
            func()
            print(f"OK  {name}")
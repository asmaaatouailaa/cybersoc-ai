"""Script-style tests for prompts/*.yaml (run: python tests/test_prompts.py)."""

import os
import string
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import yaml  # noqa: E402

from schemas.models import Alert, TriageResult  # noqa: E402

with open(os.path.join(ROOT, "prompts", "triage.v1.yaml"), encoding="utf-8") as f:
    p = yaml.safe_load(f)

# 1. Required keys are present
for key in ("name", "version", "input_variables", "output_schema", "system", "user", "example_output"):
    assert key in p, f"missing key: {key}"
assert p["name"] == "triage" and p["version"] == 1
assert p["output_schema"] == "TriageResult"

# 2. The {placeholders} in the user template match input_variables exactly
used = {field for _, field, _, _ in string.Formatter().parse(p["user"]) if field}
declared = set(p["input_variables"])
assert used == declared, f"template/variables mismatch: {used ^ declared}"

# 3. Every input variable is a real Alert field
unknown = declared - set(Alert.model_fields)
assert not unknown, f"not Alert fields: {unknown}"

# 4. The example output is a valid TriageResult
example = TriageResult.model_validate_json(p["example_output"])
assert example.alert_id == "A-001"

print("prompt tests passed")
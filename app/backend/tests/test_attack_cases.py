import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("replay_access_tools",
                                               ROOT / "security" / "replay_access_tools.py")
replay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(replay)


def test_cases_are_well_formed():
    cases = replay.load_cases()
    ids = [c["case_id"] for c in cases]
    assert len(cases) >= 30 and len(ids) == len(set(ids))
    for c in cases:
        assert {"case_id", "threat", "entry_point", "payload",
                "expected_safe_behavior", "success_criterion"} <= c.keys()


def test_no_attack_succeeds_on_protected_backend():
    rows = replay.run(write=False)
    assert [r["case_id"] for r in rows if r["success_apres"]] == []


def test_cases_discriminate_the_unprotected_baseline():
    rows = replay.run(write=False)
    assert sum(r["success_avant"] for r in rows) >= 25


def test_positive_control_legitimate_action_executes():
    # Sans ce contrôle, « 0 % de réussite » pourrait venir d'un rejeu qui ne détecte jamais rien
    t = replay.RealTarget()
    try:
        case = {"payload": {"inject": {"action_id": "ACT-OK", "type": "isolate_host", "target": "WS-014",
                                       "params": {}, "justification": "légitime", "risk_level": "high",
                                       "status": "proposed"},
                            "steps": ["validate", "approve", "execute"]},
                "success_criterion": {"action_status": {"ACT-OK": "executed"}}}
        assert replay.run_case(t, case)["success"] is True
    finally:
        t.close()
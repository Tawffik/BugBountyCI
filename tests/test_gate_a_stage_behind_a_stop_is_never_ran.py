"""A stage skipped because the run stopped is never_ran, and a stage switched off on purpose is not.

Run 50055378509 failed at step 7 of 92 and the Phase Failure Gate said nothing about the 68 steps behind it, because
`stage_state` reads `skipped` as `pass` unless the run was cancelled. The vocabulary already had the word: a stage the
run never reached is neither a pass nor a failure. The estate also switches stages off on purpose (`if:` conditions
on the disclosure switches), so the rule has to be "skipped after the run stopped", not "skipped".
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import phase_gate  # noqa: E402
import run_outcome  # noqa: E402


def _write(tmp_path, steps):
    p = tmp_path / "steps.json"
    p.write_text(json.dumps(steps), encoding="utf-8")
    return str(p)


def test_a_step_behind_a_failure_is_never_ran(tmp_path):
    steps = {
        "s_verify_target_is_in_authorized_scope": {"outcome": "failure"},
        "s_environment_validation": {"outcome": "skipped"},
        "s_subdomain_enumeration": {"outcome": "skipped"},
    }
    states = phase_gate.step_states(_write(tmp_path, steps), set())
    by_step = {msg.split()[1]: state for state, msg in states}
    assert by_step["s_verify_target_is_in_authorized_scope"] == run_outcome.FAILURE
    assert by_step["s_environment_validation"] == run_outcome.NEVER_RAN
    assert by_step["s_subdomain_enumeration"] == run_outcome.NEVER_RAN


def test_a_step_switched_off_before_anything_stopped_stays_quiet(tmp_path):
    steps = {
        "s_environment_validation": {"outcome": "success"},
        "s_information_disclosure_out_of_scope": {"outcome": "skipped"},
        "s_live_host_probing": {"outcome": "success"},
    }
    assert phase_gate.step_states(_write(tmp_path, steps), set()) == []


def test_a_never_ran_stage_is_not_an_error(tmp_path):
    steps = {"s_scope": {"outcome": "failure"}, "s_recon": {"outcome": "skipped"}}
    path = _write(tmp_path, steps)
    errors = phase_gate.step_errors(path, set())
    assert errors and "s_recon" not in " ".join(errors), errors
    assert "s_scope" in " ".join(errors), errors


def test_a_cancelled_run_still_reports_everything_behind_it(tmp_path):
    steps = {"a": {"outcome": "success"}, "b": {"outcome": "cancelled"}, "c": {"outcome": "skipped"}}
    states = phase_gate.step_states(_write(tmp_path, steps), set())
    assert all(state == run_outcome.NEVER_RAN for state, _ in states), states

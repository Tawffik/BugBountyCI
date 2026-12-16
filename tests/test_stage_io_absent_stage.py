"""A stage nobody recorded is not a stage that ran.

2026-12-16: `_stage_ran()` answered yes for anything whose status was not in NOT_RUN_STATUSES, and a
stage with no phase record and no step outcome has an empty status. So the gate demanded the outputs
of stages that never started. It showed up in the fault harness - only the step under test is in the
steps context there - as:

    stage_io: s_subdomain_enumeration declares subdomains/amass.txt as an output; the file is
    absent at the end of the run (stage status: ok)

which is a contradiction the run could not have produced, and it kept the control transcript red and
the step-id pin immovable for a day.

The two cases below are the whole fix: silence is not a record, and a recorded success with a
missing declared output is still a contradiction.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import stage_io  # noqa: E402


def a_stage(step_name: str, out: str, conclusion=None) -> dict:
    return {
        "id": "s_" + step_name.lower().replace(" ", "_"),
        "name": step_name,
        "phase": None,
        "outputs": [{"path": out, "expect": "present", "enforce": "fail"}],
        "inputs": [],
        "run": {"conclusion": conclusion},
    }


def run_gate(tmp_path: Path, stage: dict) -> tuple:
    """The contract carries the run's own conclusion for each stage (build_contract bakes it in)."""
    rd = tmp_path / "results" / "1-1"
    rd.mkdir(parents=True)
    return stage_io.check_stage_io(rd, {"run_steps_provided": True, "stages": [stage]})


def test_a_stage_absent_from_the_steps_context_with_no_phase_record_is_not_run(tmp_path):
    stage = a_stage("Subdomain Enumeration", "subdomains/amass.txt", conclusion=None)
    failures, warnings, summary = run_gate(tmp_path, stage)
    assert failures == [], "a stage that never ran was reported as a contradiction: %r" % failures
    assert summary.get("checked_outputs", 0) == 0, summary


def test_a_stage_with_outcome_success_and_a_missing_output_is_still_a_failure(tmp_path):
    stage = a_stage("Subdomain Enumeration", "subdomains/amass.txt", conclusion="success")
    failures, _warnings, _summary = run_gate(tmp_path, stage)
    assert len(failures) == 1, failures
    assert "subdomains/amass.txt" in failures[0] and "absent" in failures[0]


def test_a_stage_the_run_skipped_is_not_run(tmp_path):
    stage = a_stage("Subdomain Enumeration", "subdomains/amass.txt", conclusion="skipped")
    failures, _warnings, _summary = run_gate(tmp_path, stage)
    assert failures == [], failures

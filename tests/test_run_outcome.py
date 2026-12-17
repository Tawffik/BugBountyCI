"""A cancelled run reports cancelled, never failure, and the stages it never reached are `never_ran`.

Run 50032674405 is the case this pins: cancelled at step 21 of 92, its own conclusion `cancelled`, and the Phase
Failure Gate concluded `failure` - from 71 skipped steps, a health report a later step never wrote, and one phase
refusal about a report that was never filled in.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import run_outcome  # noqa: E402


def test_the_shared_vocabulary_has_four_words():
    assert (run_outcome.PASS, run_outcome.FAILURE, run_outcome.NEVER_RAN, run_outcome.CANCELLED) == \
        ("pass", "failure", "never_ran", "cancelled")


def test_any_cancelled_step_makes_the_run_cancelled_not_failed():
    steps = {"a": {"outcome": "success"}, "b": {"outcome": "cancelled"}, "c": {"outcome": "skipped"}}
    assert run_outcome.run_state(steps) == run_outcome.CANCELLED


def test_a_failure_with_no_cancel_is_still_a_failure():
    assert run_outcome.run_state({"a": {"outcome": "failure"}}) == run_outcome.FAILURE


def test_a_stage_the_cancelled_run_never_reached_is_never_ran_not_pass_not_failure():
    assert run_outcome.stage_state("skipped", run_outcome.CANCELLED) == run_outcome.NEVER_RAN
    assert run_outcome.stage_state("cancelled", run_outcome.CANCELLED) == run_outcome.NEVER_RAN


def test_in_a_run_that_finished_a_skipped_stage_is_not_called_never_ran():
    """The third state is about a stopped run. A skip in a run that finished is a different fact."""
    assert run_outcome.stage_state("skipped", run_outcome.PASS) == run_outcome.PASS


def test_never_reached_keeps_the_workflow_order():
    steps = {"a": {"outcome": "success"}, "b": {"outcome": "cancelled"},
             "c": {"outcome": "skipped"}, "d": {"outcome": "skipped"}}
    assert run_outcome.never_reached(steps) == ["b", "c", "d"]


def _run_gate(tmp_path, steps, failures=""):
    rd = tmp_path / "results" / "1-2"
    (rd / "logs").mkdir(parents=True)
    (rd / "logs" / "phase_failures.txt").write_text(failures, encoding="utf-8")
    steps_file = tmp_path / "steps.json"
    steps_file.write_text(json.dumps(steps), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(REPO / "scripts/phase_gate.py"),
                           "--results-dir", str(rd), "--steps", str(steps_file)],
                          capture_output=True, text=True, cwd=str(REPO))
    record = json.loads((rd / "meta" / "run_outcome.json").read_text(encoding="utf-8"))
    return proc, record


def test_a_cancelled_run_is_cancelled_and_still_names_what_it_never_reached(tmp_path):
    proc, record = _run_gate(tmp_path, {"a": {"outcome": "success"}, "b": {"outcome": "cancelled"},
                                        "c": {"outcome": "skipped"}},
                             failures="report_guard: the exported report still reads like a template\n")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert record["verdict"] == "cancelled"
    assert record["never_reached"] and "c" in " ".join(record["never_reached"])
    assert any("report_guard" in f for f in record["observed_failures"]), record["observed_failures"]


def test_the_same_failures_in_a_run_that_finished_are_a_failure(tmp_path):
    """The failing twin: the identical failure log, without the cancel, must still fail the run."""
    proc, record = _run_gate(tmp_path, {"a": {"outcome": "success"}, "c": {"outcome": "success"}},
                             failures="report_guard: the exported report still reads like a template\n")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert record["verdict"] == "failure"


def _gate_with_no_input(tmp_path, produce_rows=0):
    """A finished run whose only notable fact is that one step had nothing to work on."""
    rd = tmp_path / "results" / "1-2"
    (rd / "logs").mkdir(parents=True)
    (rd / "logs" / "phase_failures.txt").write_text("", encoding="utf-8")
    (rd / "meta" / "refusals").mkdir(parents=True)
    (rd / "meta" / "refusals" / "s_export_agent_handoff.json").write_text(json.dumps(
        {"step": "s_export_agent_handoff", "path": "live/live.txt", "rows": 0, "state": "empty",
         "expected_rows": produce_rows, "outcome": "failure" if produce_rows else "no_input",
         "reason": f"no input: live/live.txt, 0 row(s)"}), encoding="utf-8")
    (rd / "meta" / "pipeline_health.md").write_text("## Overall: OK\n", encoding="utf-8")
    steps = tmp_path / "steps.json"
    steps.write_text(json.dumps({"a": {"outcome": "success"}}), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(REPO / "scripts/phase_gate.py"), "--results-dir", str(rd),
                           "--steps", str(steps)], capture_output=True, text=True, cwd=str(REPO))
    return proc, json.loads((rd / "meta" / "run_outcome.json").read_text(encoding="utf-8"))


def test_an_empty_target_is_no_input_not_a_failure(tmp_path):
    proc, record = _gate_with_no_input(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert record["verdict"] == "no_input", record
    assert record["no_input"] and "live/live.txt" in record["no_input"][0]
    assert "no_input" in proc.stdout


def test_the_same_empty_file_is_a_failure_when_the_producer_promised_rows(tmp_path):
    proc, record = _gate_with_no_input(tmp_path, produce_rows=42)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert record["verdict"] == "failure", record

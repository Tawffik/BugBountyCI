"""A run that stopped before the model steps has no context figure, and that is not a failure.

Run 50055378509: refused at its scope step, steps 62 to 71 skipped, no model call made, and `s_context_budget`
exited 1 - so the Phase Failure Gate listed a stage the run never reached beside the one that actually refused it.
The distinction the gate exists for is the one that got lost: never_ran is neither a pass nor a failure, and red
stays for the case where a model step ran and the door recorded nothing.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import context_budget as cb  # noqa: E402

REFUSED_RUN = {
    "s_verify_target_is_in_authorized_scope": {"outcome": "failure"},
    "s_data_fence": {"outcome": "success"},
    "s_ai_agent_phase_1": {"outcome": "skipped"},
    "s_ai_agent_phase_6_chain_analysis": {"outcome": "skipped"},
    "s_ai_final_security_report": {"outcome": "skipped"},
}
RAN_MODEL_STEP = dict(REFUSED_RUN, **{"s_ai_agent_phase_1": {"outcome": "success"}})


def _results(tmp_path):
    rd = tmp_path / "results" / "run"
    (rd / "meta").mkdir(parents=True)
    return rd


def test_no_events_and_no_model_step_is_never_ran(tmp_path, capsys):
    rd = _results(tmp_path)
    rc = cb.main(["--results", str(rd), "--steps-json", json.dumps(REFUSED_RUN)])
    out = capsys.readouterr().out
    assert rc == 3, out
    assert "never_ran" in out, out
    record = json.loads((rd / "meta" / "context-tokens.json").read_text())
    assert record["outcome"] == "never_ran", record
    assert record["max_context_tokens"] is None, record
    assert "not a pass, not a failure" in record["note"], record


def test_a_model_step_that_finished_with_no_events_is_a_failure(tmp_path, capsys):
    rd = _results(tmp_path)
    rc = cb.main(["--results", str(rd), "--steps-json", json.dumps(RAN_MODEL_STEP)])
    capsys.readouterr()
    assert rc == 1, "a model step ran and the door wrote no event: that is the defect red is for"


def test_without_a_steps_context_it_stays_a_failure(tmp_path, capsys):
    """The old behaviour, kept where the instrument cannot tell the two cases apart."""
    rd = _results(tmp_path)
    rc = cb.main(["--results", str(rd)])
    capsys.readouterr()
    assert rc == 1


def test_events_with_calls_report_the_number(tmp_path, capsys):
    rd = _results(tmp_path)
    (rd / "meta" / "fence-events.jsonl").write_text(
        json.dumps({"kind": "call", "context_tokens": 27000}) + "\n" +
        json.dumps({"kind": "call", "context_tokens": 31000}) + "\n", encoding="utf-8")
    rc = cb.main(["--results", str(rd), "--steps-json", json.dumps(REFUSED_RUN)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "max 31000" in out, out
    record = json.loads((rd / "meta" / "context-tokens.json").read_text())
    assert record["max_context_tokens"] == 31000, record


def test_the_workflow_passes_the_steps_context_and_tolerates_exit_3():
    text = (REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text(encoding="utf-8")
    assert "--steps-json" in text, "the context budget step does not pass the steps context"
    assert 'if [ "$_cb" -eq 3 ]' in text, "the step does not treat never_ran as non-fatal"

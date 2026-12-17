"""The report a lane reads first must know the run stopped, and it runs before the gate that decides that.

Run 50057082301 was stopped by the fence gate at step 62, and its `triage/final_report.md` said "the scan completed
and the collection was incomplete" and pointed at GATE_0 and EASY_WINS. The report is built by step 80 through
`pipeline_health_report.sh` -> `run_rrp_triage_bundle.sh` -> this script, and the gate's `meta/run_outcome.json` is
written at step 94, after the artifact upload. So the fix that read that file passed its own test - which wrote the
file - and could not fire in the pipeline it was written for. The steps context is in every step, so it is the
instrument to use.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_run_final_report as brf  # noqa: E402

# The shape of run 50057082301: the scope step passed, the pre-AI fence gate refused, everything behind it skipped.
REFUSED = {
    "s_provision_scope": {"outcome": "success"},
    "s_verify_target_is_in_authorized_scope": {"outcome": "success"},
    "s_subdomain_enumeration": {"outcome": "success"},
    "s_url_collection": {"outcome": "success"},
    "s_data_fence_pre_ai": {"outcome": "failure"},
    "s_ai_agent_phase_1_target_intelligence": {"outcome": "skipped"},
    "s_ai_agent_phase_6_chain_analysis": {"outcome": "skipped"},
    "s_phase_failure_gate": {"outcome": "skipped"},
}
HEALTHY = {k: {"outcome": "success"} for k in REFUSED}


def _rd(tmp_path, phases=None):
    rd = tmp_path / "results" / "run"
    (rd / "meta").mkdir(parents=True)
    (rd / "meta" / "engine_health.json").write_text(json.dumps(
        {"overall": "DEGRADED", "phases": phases or {"nuclei": {"status": "EMPTY"}}}), encoding="utf-8")
    return rd


def test_a_refused_run_is_failed_and_names_where_it_stopped(tmp_path):
    rd = _rd(tmp_path)
    report = brf.build(str(rd), "www.ifood.com.br", steps=REFUSED)
    assert report["run_state"] == "FAILED", report
    assert report["verdict"] == "failure", report
    assert report["stopped_at"] == "s_data_fence_pre_ai", report
    assert report["never_reached"] >= 3, report
    assert "nothing in this artifact measures the target" in report["run_state_sentence"], report
    text = brf.render_md(report, str(rd))
    assert "the scan completed" not in text, text
    assert "nothing in this artifact is a lead" in text, text


def test_a_clean_steps_context_leaves_the_old_sentence_alone(tmp_path):
    rd = _rd(tmp_path)
    report = brf.build(str(rd), "example.com", steps=HEALTHY)
    assert report["run_state"] == "COMPLETED_WITH_COLLECTION_GAPS", report
    assert report["verdict"] is None, report


def test_a_cancelled_step_is_cancelled(tmp_path):
    rd = _rd(tmp_path)
    steps = dict(HEALTHY, **{"s_url_collection": {"outcome": "cancelled"}})
    report = brf.build(str(rd), "example.com", steps=steps)
    assert report["run_state"] == "CANCELLED", report


def test_the_gate_record_still_wins_when_it_is_there(tmp_path):
    """A lane re-running this over a finished artifact has the gate's own file, and that is the better source."""
    rd = _rd(tmp_path)
    (rd / "meta" / "run_outcome.json").write_text(json.dumps(
        {"verdict": "cancelled", "never_reached": ["step s_x was never reached - the run stopped before it"]}))
    report = brf.build(str(rd), "example.com", steps=HEALTHY)
    assert report["run_state"] == "CANCELLED", report


def test_the_workflow_hands_the_steps_context_to_the_report():
    """The wiring is the instrument: a step that builds the report without the steps context cannot say it stopped."""
    wf = (ROOT / ".github" / "workflows" / "zero-track-hunter.yml").read_text(encoding="utf-8")
    start = wf.index('id: s_pipeline_health_report')
    block = wf[start:start + 900]
    assert "STEPS_JSON" in block, block
    bundle = (ROOT / "scripts" / "run_rrp_triage_bundle.sh").read_text(encoding="utf-8")
    assert "STEPS_JSON" in bundle and "--steps-json" in bundle, bundle[-600:]

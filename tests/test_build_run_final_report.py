import json
from pathlib import Path
from build_run_final_report import build, main
import sys


def test_final_report_writes(tmp_path, monkeypatch):
    rd = tmp_path / "r"
    (rd / "triage").mkdir(parents=True)
    (rd / "meta").mkdir()
    (rd / "detection").mkdir()
    (rd / "meta" / "engine_health.json").write_text(json.dumps({"overall": "OK"}))
    (rd / "detection" / "metrics.json").write_text(json.dumps({"overall": {"total_candidates": 1, "raw_signal_count": 0, "likely_duplicate_clusters": []}}))
    (rd / "triage" / "GATE_0.md").write_text("# gate\n")
    monkeypatch.setattr(sys, "argv", ["x", "--results-dir", str(rd), "--target", "example.com"])
    assert main() == 0
    assert (rd / "triage" / "final_report.md").is_file()
    assert (rd / "triage" / "final_report.json").is_file()


def test_a_run_that_stopped_says_so_instead_of_completed_with_collection_gaps(tmp_path):
    """Run 50055378509: refused at its scope step, and the artifact said "the scan completed"."""
    from build_run_final_report import render_md
    rd = tmp_path / "r"
    (rd / "triage").mkdir(parents=True)
    (rd / "meta").mkdir()
    (rd / "detection").mkdir()
    (rd / "meta" / "engine_health.json").write_text(json.dumps(
        {"overall": "BROKEN", "phases": {"github_recon": {"status": "NOT_RUN"}}}))
    (rd / "meta" / "run_outcome.json").write_text(json.dumps({
        "verdict": "failure",
        "never_reached": ["step s_environment_validation was never reached - the run stopped before it"],
        "observed_failures": ["step s_verify_target_is_in_authorized_scope outcome=failure - the step did not finish"],
    }))
    report = build(str(rd), "ifood")
    assert report["run_state"] == "FAILED", report
    assert report["verdict"] == "failure", report
    assert report["stopped_at"] == "s_environment_validation", report
    assert report["never_reached"] == 1, report
    assert "nothing in this artifact measures the target" in report["run_state_sentence"], report
    text = render_md(report, str(rd))
    assert "verdict (phase failure gate)" in text, text
    assert "nothing in this artifact is a lead" in text, text


def test_a_cancelled_run_reports_cancelled(tmp_path):
    rd = tmp_path / "r"
    (rd / "meta").mkdir(parents=True)
    (rd / "meta" / "run_outcome.json").write_text(json.dumps(
        {"verdict": "cancelled", "never_reached": ["step b was never reached - the run stopped before it"]}))
    report = build(str(rd), "example.com")
    assert report["run_state"] == "CANCELLED", report
    assert "cancelled" in report["run_state_sentence"], report


def test_without_a_gate_record_the_old_sentence_still_applies(tmp_path):
    rd = tmp_path / "r"
    (rd / "meta").mkdir(parents=True)
    (rd / "meta" / "engine_health.json").write_text(json.dumps({"overall": "OK", "phases": {"x": {"status": "OK"}}}))
    report = build(str(rd), "example.com")
    assert report["run_state"] == "COMPLETED", report
    assert report["verdict"] is None, report

"""One run, one word.

Run 49587074035 ended with conclusion `failure` (the Phase Failure Gate, on amass), `meta/pipeline_health.md` saying
"Overall: BROKEN", and `triage/final_report.md` saying `engine_health: BROKEN` with 0 effective signals - three words in
three files, none of which said what was true: the scan completed, the collection was incomplete, no evidence was
produced. These cases fix the vocabulary.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import build_run_final_report as fr  # noqa: E402


def test_a_run_whose_collectors_failed_is_not_called_complete():
    phase_health = {"discovery": "OK", "archive_sensitive_probe": "ERROR", "nuclei": "NOT_RUN"}
    state, sentence = fr.run_state(phase_health, ["phase subdomain-enum/amass exit 124"], "BROKEN")
    assert state == "COMPLETED_WITH_COLLECTION_GAPS"
    assert "collection was incomplete" in sentence
    assert "amass" in sentence or "archive_sensitive_probe" in sentence


def test_a_clean_run_is_called_complete():
    phase_health = {"discovery": "OK", "live_probe": "OK"}
    state, sentence = fr.run_state(phase_health, [], "OK")
    assert state == "COMPLETED"
    assert "collection was incomplete" not in sentence


def test_a_run_with_no_phases_is_not_run_rather_than_complete():
    state, sentence = fr.run_state({}, [], None)
    assert state == "NOT_RUN"


def test_the_real_shape_is_read_not_treated_as_absent():
    # meta/engine_health.json holds `phases` as {name: {status: ...}}, and an absent field would answer NOT_RUN for a
    # run that ran. This is the shape from run 49587074035.
    phases = {"github_recon": {"status": "PARTIAL"},
              "access_control": {"status": "ok"},
              "archive_sensitive_probe": {"status": "ERROR"}}
    state, sentence = fr.run_state(phases, [], "BROKEN")
    assert state == "COMPLETED_WITH_COLLECTION_GAPS"
    assert "archive_sensitive_probe" in sentence

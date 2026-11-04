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

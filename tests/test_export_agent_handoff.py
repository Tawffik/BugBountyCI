import json
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "export_agent_handoff.py"


def test_export_handoff(tmp_path):
    results = tmp_path / "results" / "123-example.com"
    (results / "extracted" / "triage").mkdir(parents=True)
    (results / "live").mkdir()
    (results / "extracted" / "triage" / "leads.jsonl").write_text(
        json.dumps({"id": "l1", "type": "IDOR", "severity": "high", "confidence": "medium",
                    "source": "hunter", "status": "lead", "evidence": "GET /x", "dedupe_key": "d1"}) + "\n"
    )
    (results / "live" / "hostname_targets.txt").write_text("example.com\napi.example.com\n")
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n")
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out),
                           "--scope-file", str(scope), "--platform", "bugcrowd",
                           "--program", "example"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    handoff = json.loads((out / "handoff.json").read_text())
    assert handoff["schema_version"] == "1.0"
    assert handoff["target_profile"]["platform"] == "bugcrowd"
    assert handoff["leads"][0]["class"] == "IDOR"
    assert len(handoff["assets"]) == 2
    assert (out / "leads.jsonl").exists()


def test_workflow_uploads_handoff():
    text = (REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text(encoding="utf-8")
    assert "Export Agent handoff" in text
    assert "agent-handoff/${TARGET}" in text
    assert "handoff export" in text


def test_first_seen_uses_run_summary_date(tmp_path):
    results = tmp_path / "results" / "456-example.com"
    results.mkdir(parents=True)
    (results / "live.txt").write_text("a.example.com\n")
    (results / "summary.md").write_text(
        "# Recon Summary: example.com\nLast Updated: 2026-10-01T20:15:31Z\nStatus: COMPLETE\n"
    )
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    handoff = json.loads((out / "handoff.json").read_text())
    assert handoff["assets"][0]["observed_in_run"] == "2026-10-01"
    assert handoff["assets"][0]["observation_source"] == "run_summary"
    assert handoff["run_meta"]["run_date"] == "2026-10-01"
    # The run date must never masquerade as a per-asset first-ever-seen date.
    assert "first_seen" not in handoff["assets"][0]


def test_first_seen_falls_back_to_export_time_labeled(tmp_path):
    results = tmp_path / "results" / "789-example.com"
    results.mkdir(parents=True)
    (results / "live.txt").write_text("a.example.com\n")
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    handoff = json.loads((out / "handoff.json").read_text())
    assert handoff["assets"][0]["observed_in_run"] is None
    assert handoff["assets"][0]["observation_source"] == "unknown"
    assert "first_seen" not in handoff["assets"][0]
    assert handoff["run_meta"]["run_date"] is None

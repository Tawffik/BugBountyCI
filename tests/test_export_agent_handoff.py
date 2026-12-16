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
    (results / "artifacts").mkdir()
    (results / "artifacts" / "proof.txt").write_text("GET /x -> 200\n")
    (results / "extracted" / "triage" / "leads.jsonl").write_text(
        # The host is part of the fixture since 2026-12-15: a lead that cannot name the asset it came from is
        # refused by the exporter now, so a lead without one would not reach the handoff at all.
        json.dumps({"id": "l1", "type": "IDOR", "severity": "high", "confidence": "medium", "host": "api.example.com",
                    "source": "hunter", "status": "lead", "evidence": "artifacts/proof.txt", "dedupe_key": "d1"}) + "\n"
    )
    (results / "live" / "hostname_targets.txt").write_text("example.com\napi.example.com\n")
    scope = tmp_path / "scope.txt"
    scope.write_text("*.example.com\nexample.com\n")
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out),
                           "--scope-file", str(scope), "--platform", "bugcrowd",
                           "--program", "example", "--scope-verdict", "ok"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    handoff = json.loads((out / "handoff.json").read_text())
    assert handoff["schema_version"] == "1.1"
    assert handoff["target_profile"]["platform"] == "bugcrowd"
    assert handoff["leads"][0]["class"] == "IDOR"
    assert len(handoff["assets"]) == 2
    assert (out / "leads.jsonl").exists()


def test_workflow_uploads_handoff():
    text = (REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text(encoding="utf-8")
    assert "Export Agent handoff" in text
    assert "agent-handoff/${TARGET}" in text
    assert "handoff export" in text

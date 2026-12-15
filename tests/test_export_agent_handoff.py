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


def _run(tmp_path, hosts, leads, scope_lines):
    results = tmp_path / "results" / "run-1"
    (results / "triage").mkdir(parents=True)
    (results / "live").mkdir()
    (results / "live" / "live.txt").write_text("".join(h + "\n" for h in hosts))
    (results / "triage" / "leads.jsonl").write_text("".join(json.dumps(r) + "\n" for r in leads))
    scope = tmp_path / "scope.txt"
    scope.write_text("".join(s + "\n" for s in scope_lines))
    out = tmp_path / "handoff"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--target", "example.com", "--out", str(out),
                           "--scope-file", str(scope)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return out


def test_a_lead_on_a_host_past_the_asset_cap_keeps_its_host(tmp_path):
    """The cap is a display budget. It cost leads their host until 2026-12-15."""
    hosts = [f"h{i:03d}.example.com" for i in range(700)]
    leads = [{"id": "far", "host": "h650.example.com", "class": "idor",
              "severity": "high", "confidence": "high", "dedupe_key": "far"}]
    out = _run(tmp_path, hosts, leads, ["*.example.com"])
    lead = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()]
    assert lead[0]["host"] == "h650.example.com", "a lead lost its host to the asset cap"
    meta = json.loads((out / "run_meta.json").read_text())
    assert meta["x"]["assets_available"] == 700
    assert meta["x"]["assets_exported"] == 500
    assert meta["x"]["assets_truncated"] is True


def test_a_truncated_asset_list_is_reported_not_silent(tmp_path):
    hosts = [f"h{i:03d}.example.com" for i in range(600)]
    out = _run(tmp_path, hosts, [], ["*.example.com"])
    meta = json.loads((out / "run_meta.json").read_text())
    assert meta["x"]["assets_truncated"] is True
    assert meta["x"]["assets_available"] == 600


def test_a_lead_whose_host_is_refused_says_so(tmp_path):
    """Dropping the key with no marker reads as 'the producer had no host'."""
    leads = [{"id": "x", "host": "elsewhere.test", "class": "xss",
              "severity": "high", "confidence": "low", "dedupe_key": "x"}]
    out = _run(tmp_path, ["h000.example.com"], leads, ["*.example.com"])
    lead = [json.loads(l) for l in (out / "leads.jsonl").read_text().splitlines() if l.strip()][0]
    assert "host" not in lead
    assert lead["x"]["scope_host_refused"] == "elsewhere.test"
    meta = json.loads((out / "run_meta.json").read_text())
    assert meta["x"]["leads_scope_refused"] == 1

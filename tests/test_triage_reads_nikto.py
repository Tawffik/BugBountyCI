"""Nikto's lines were in the artifact and in no rule, so 8 facts vanished without a reason.

Run 49923903214 wrote `nuclei/nikto_findings.txt` with 8 lines naming 4 hosts. The lead stage read 14 other sources
and said nothing about this one, which left a reader unable to tell a source nobody read from a source that found
nothing. The source is now read, and each line lands in the ledger as a named `observed_only` refusal - not as a
lead, because a missing header is a fact about the edge and asserts nothing a lane can validate.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "run_triage_prioritization.py"


def _run(tmp_path):
    rd = tmp_path / "results" / "run"
    (rd / "nuclei").mkdir(parents=True)
    (rd / "recon").mkdir(parents=True)
    (rd / "recon" / "S2-live-2026-12-16.tsv").write_text(
        "host\tverdict\ttechnique\tstatus\tdetail\napi.example\tlive\thttpx\t200\tok\n", encoding="utf-8")
    lines = [f"[https://api{'-' + str(i) if i else ''}.example] + GET /: The anti-clickjacking X-Frame-Options "
             f"header is not present." for i in range(4)]
    (rd / "nuclei" / "nikto_findings.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(SCRIPT), "--results-dir", str(rd)],
                       capture_output=True, text=True, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    return rd, r


def test_nikto_is_a_source_the_ledger_names(tmp_path):
    rd, r = _run(tmp_path)
    summary = json.loads((rd / "triage" / "triage_summary.json").read_text())
    assert "nuclei/nikto_findings.txt" not in summary.get("sources_absent", []), summary.get("sources_absent")
    assert "nuclei/nikto_findings.txt" not in summary.get("sources_empty", []), summary.get("sources_empty")
    refused = [json.loads(l) for l in (rd / "triage" / "leads-refused.jsonl").read_text().splitlines() if l.strip()]
    nikto = [x for x in refused if x.get("source") == "nuclei/nikto_findings.txt"]
    assert len(nikto) == 4, (len(nikto), refused[:2])
    assert all(x["reason_code"] == "observed_only" for x in nikto), nikto
    assert all(x["host"] for x in nikto), "a refusal that names no host cannot be checked by a reader"
    leads = (rd / "triage" / "leads.jsonl")
    shipped = [json.loads(l) for l in leads.read_text().splitlines() if l.strip()] if leads.exists() else []
    assert not [x for x in shipped if x.get("source") == "nuclei/nikto_findings.txt"], \
        "a header observation is not a lead: shipping it would be tuning the rule to produce work"

"""The only record a refused run leaves has to be readable.

The step used to paste the scope phase's `detail` into `scope-verdict.json` with `printf`. A detail containing a
double quote - the phase machinery writes prose into that field - produced a file no reader could parse, and that
file is the whole trace of a refused run.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "write_refusal_record.py"


def _run(tmp_path, detail, status="refused"):
    ph = tmp_path / "scope_verify.json"
    ph.write_text(json.dumps({"status": status, "detail": detail}), encoding="utf-8")
    out = tmp_path / "agent-handoff" / "example"
    r = subprocess.run([sys.executable, str(SCRIPT), "--phase-file", str(ph), "--programme", "prog",
                        "--target", "example.test", "--out-dir", str(out), "--run-id", "123"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads((out / "scope-verdict.json").read_text()), (out / "REFUSED.md").read_text()


def test_a_detail_with_quotes_and_newlines_still_writes_parseable_json(tmp_path):
    detail = 'scope row for "example.test" missing\nsecond line — with an em dash and a \\ backslash'
    rec, md = _run(tmp_path, detail)
    assert rec["verdict"] == "refused" and rec["authorised"] is False
    assert detail in rec["reason"], rec["reason"]
    assert rec["target"] == "example.test" and rec["programme"] == "prog" and rec["run_id"] == "123"
    assert detail in md


def test_a_missing_phase_file_is_said_out_loud(tmp_path):
    out = tmp_path / "agent-handoff" / "example"
    r = subprocess.run([sys.executable, str(SCRIPT), "--phase-file", str(tmp_path / "nope.json"),
                        "--programme", "prog", "--target", "example.test", "--out-dir", str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    rec = json.loads((out / "scope-verdict.json").read_text())
    assert "no readable phase record" in rec["reason"], rec

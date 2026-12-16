"""A stage that did not run must not be reported as a stage that found nothing.

On run 49703413629 subzy was skipped on purpose: it has no user-agent option, and every request this estate makes
carries the programme's user agent. The step's log says "recorded as not_configured". The health report printed

    Subzy takeover findings (2nd opinion) | empty (0 of 131 subdomains) - a real result

because the anchor reads the input check, which found a healthy input and an empty artefact. An empty artefact from a
stage that never ran is exactly the confusion the whole harness is built to prevent, so the stage writes the row that
says it did not run.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import input_guard as ig  # noqa: E402

STAGE = "early_scanners/subzy"


def _results(tmp_path):
    rd = tmp_path / "results" / "run"
    (rd / "subdomains").mkdir(parents=True)
    (rd / "targeted").mkdir(parents=True)
    (rd / "subdomains" / "all_subs.txt").write_text("a.example\nb.example\n", encoding="utf-8")
    (rd / "targeted" / "subzy_takeover.txt").write_text("", encoding="utf-8")
    return rd


def test_an_empty_artefact_from_a_stage_that_ran_is_a_real_result(tmp_path):
    rd = _results(tmp_path)
    ig.check(rd, STAGE, ["subdomains/all_subs.txt"], output="targeted/subzy_takeover.txt", unit="subdomains")
    status = ig.anchor(rd)["stages"][STAGE]["status"]
    assert status == "empty", status


def test_a_stage_that_did_not_run_says_not_run_and_carries_its_reason(tmp_path):
    rd = _results(tmp_path)
    ig.check(rd, STAGE, ["subdomains/all_subs.txt"], output="targeted/subzy_takeover.txt", unit="subdomains")
    reason = "subzy has no user-agent option, and a request without the programme's user agent does not go out"
    rc = ig.main(["not-configured", "--results-dir", str(rd), "--stage", STAGE, "--message", reason])
    assert rc == 0
    entry = ig.anchor(rd)["stages"][STAGE]
    assert entry["status"] == "not_run", entry
    assert reason in entry["message"], entry["message"]


def test_the_result_printer_repeats_the_reason_rather_than_a_zero(tmp_path, capsys):
    rd = _results(tmp_path)
    ig.check(rd, STAGE, ["subdomains/all_subs.txt"], output="targeted/subzy_takeover.txt", unit="subdomains")
    reason = "subzy has no user-agent option"
    ig.main(["not-configured", "--results-dir", str(rd), "--stage", STAGE, "--message", reason])
    capsys.readouterr()
    ig.main(["result", "--results-dir", str(rd), "--stage", STAGE])
    out = capsys.readouterr().out
    assert "empty - a real result" not in out, out
    assert reason in out, out


def test_a_slashed_phase_name_is_written_where_it_can_be_read(tmp_path):
    """`mkdir -p` of the phases directory alone left `early_scanners/subzy.json` unwritable, so the record vanished."""
    import subprocess
    rd = tmp_path / "results" / "run"
    (rd / "meta").mkdir(parents=True)
    script = tmp_path / "run.sh"
    script.write_text(
        f". {REPO / 'scripts' / 'pipeline_lib.sh'}\n"
        f'write_phase_status "{rd}" "early_scanners/subzy" "not_configured" "no user agent"\n',
        encoding="utf-8")
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    path = rd / "meta" / "phases" / "early_scanners" / "subzy.json"
    assert path.is_file(), "the phase record was written into a directory that does not exist"
    assert json.loads(path.read_text())["status"] == "not_configured"

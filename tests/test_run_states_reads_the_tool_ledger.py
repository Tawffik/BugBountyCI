"""An empty artifact plus "no recorded failure" is not a measurement about the target.

Run 49736236111's report printed, in green, "✅ Dalfox XSS findings: empty - the stage left its
output file empty and recorded no failure" and the same line for CRLFuzz, on a run where dalfox
had died with a Go panic and crlfuzz had printed its banner and stopped. The report's own header
says "read a zero as 'not scanned', never as 'clean'", and the rows below it said clean.

scripts/run_states.py now answers from the input guard's ledger first: a tool that exited
non-zero is broken, a tool that said it tested nothing is refused, and only then is an empty
file read as empty.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import run_states as rs  # noqa: E402


def a_run(tmp_path: Path, result_row: dict) -> Path:
    rd = tmp_path / "results" / "run"
    (rd / "targeted").mkdir(parents=True)
    (rd / "meta").mkdir(parents=True)
    (rd / "targeted" / "dalfox_xss.txt").write_text("")
    (rd / "meta" / "stage_inputs.jsonl").write_text(json.dumps(result_row) + "\n")
    # The tool was installed, so availability is not the answer - the ledger is.
    (rd / "meta" / "toolchain.json").write_text(json.dumps(
        {"checked": 24, "missing_at_start": [], "missing_after_install": []}))
    return rd


def installed(monkeypatch):
    """Availability is decided by shutil.which; in this test every tool is installed."""
    monkeypatch.setattr(rs.shutil, "which", lambda name: "/usr/local/bin/" + name)


def row(status: str, exit_code=0, said="") -> dict:
    return {"schema": "x", "kind": "result", "stage": "late_scanners/dalfox", "status": status,
            "tool_exit": exit_code, "tool_said": said, "input_count": 40, "output_count": 0}


def test_a_tool_that_exited_non_zero_is_broken_not_empty(tmp_path, monkeypatch):
    installed(monkeypatch)
    rd = a_run(tmp_path, row("error", 2, "panic: close of closed channel"))
    state, _missing, reason = rs.RunStates(str(rd)).resolve("Dalfox XSS findings")
    assert state == rs.BROKEN, (state, reason)
    assert "exited 2" in reason and "panic" in reason


def test_a_tool_that_refused_its_feed_has_its_own_state_and_sentence(tmp_path, monkeypatch):
    installed(monkeypatch)
    rd = a_run(tmp_path, row("refused", 0, " - No valid URLs to test."))
    state, _missing, reason = rs.RunStates(str(rd)).resolve("Dalfox XSS findings")
    assert state == rs.REFUSED, (state, reason)
    assert "No valid URLs to test." in reason


def test_a_tool_that_exited_zero_and_said_nothing_is_still_empty(tmp_path, monkeypatch):
    installed(monkeypatch)
    rd = a_run(tmp_path, row("empty", 0, "scan finished: 0 issues"))
    state, _missing, _reason = rs.RunStates(str(rd)).resolve("Dalfox XSS findings")
    assert state == rs.EMPTY, state

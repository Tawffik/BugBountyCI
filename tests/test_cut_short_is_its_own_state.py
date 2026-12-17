"""A declared truncation has to survive the whole way to the reader.

Three readers see a late-fed scanner's result, and each of them had a way to turn a cut into a pass:

* `input_guard.py result` prints the stage's line and writes the ledger row the report is built from.
  Without a `cut_short` status the row would say `empty`, which is a measurement over the whole feed.
* `run_states.py` turns that ledger row into the report's cell. Its four states had no word for "ran,
  covered part of the input, and stopped", so the cell would read green.
* `phase_gate.py` prints the warnings a reader sees in the annotations. A truncation that nobody
  prints is the quiet lie the budget was supposed to prevent.

`cut_short` is neither a pass nor a failure in any of the three: the stage did work, it says how much,
and the run's verdict is not changed by it.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import input_guard as ig  # noqa: E402
import run_states as rs  # noqa: E402
import phase_gate as pg  # noqa: E402

CUT = "cut short at 12.0 minutes over 240 of 4000 feed URLs"


def a_run(tmp_path: Path, out_lines: int = 0) -> Path:
    rd = tmp_path / "results" / "run"
    for d in ("feed", "targeted", "meta/phases"):
        (rd / d).mkdir(parents=True, exist_ok=True)
    (rd / "feed" / "dalfox_urls.txt").write_text("".join(f"https://a.example/{i}\n" for i in range(4000)))
    # The file exists and is empty: the tool was stopped before it wrote anything, which is exactly the
    # case where a missing status would read as `empty - a real result over the whole feed`.
    (rd / "targeted" / "dalfox_xss.txt").write_text("x\n" * out_lines)
    ig.append_ledger(rd, {"schema": ig.SCHEMA, "kind": "check", "ts": "2026-12-17T13:29:39Z",
                          "stage": "late_scanners/dalfox", "status": "ok", "unit": "feed URLs",
                          "input": "feed/dalfox_urls.txt", "inputs": [{"count": 4000}]})
    return rd


def result(rd: Path, *extra: str) -> str:
    cp = subprocess.run([sys.executable, str(REPO / "scripts" / "input_guard.py"), "result",
                         "--results-dir", str(rd), "--stage", "late_scanners/dalfox",
                         "--output", str(rd / "targeted" / "dalfox_xss.txt"), *extra],
                        capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    return cp.stdout.strip()


def test_the_stage_line_says_cut_short_with_both_numbers(tmp_path):
    line = result(a_run(tmp_path), "--tool-exit", "124", "--cut-short", CUT)
    assert line.startswith("⏳"), line
    assert CUT in line, line
    assert "empty" not in line.lower(), line


def test_the_ledger_row_carries_the_cut_so_the_report_can_read_it(tmp_path):
    rd = a_run(tmp_path)
    result(rd, "--tool-exit", "124", "--cut-short", CUT)
    rows = [json.loads(l) for l in (rd / "meta" / "stage_inputs.jsonl").read_text().splitlines() if l.strip()]
    row = [r for r in rows if r.get("kind") == "result"][-1]
    assert row["status"] == "cut_short", row
    assert row["cut_short"] == CUT, row


def test_a_cut_tool_is_its_own_report_state_not_empty(tmp_path, monkeypatch):
    rd = a_run(tmp_path)
    result(rd, "--tool-exit", "124", "--cut-short", CUT)
    (rd / "meta" / "toolchain.json").write_text(json.dumps(
        {"checked": 24, "missing_at_start": [], "missing_after_install": []}))
    monkeypatch.setattr(rs.shutil, "which", lambda name: "/usr/local/bin/" + name)
    state, _missing, reason = rs.RunStates(str(rd)).resolve("Dalfox XSS findings")
    assert state == rs.CUT_SHORT, (state, reason)
    assert "240 of 4000" in reason, reason


def test_the_run_summary_counts_cut_short_apart_from_empty(tmp_path, monkeypatch):
    rd = a_run(tmp_path)
    result(rd, "--tool-exit", "124", "--cut-short", CUT)
    (rd / "meta" / "toolchain.json").write_text(json.dumps(
        {"checked": 24, "missing_at_start": [], "missing_after_install": []}))
    monkeypatch.setattr(rs.shutil, "which", lambda name: "/usr/local/bin/" + name)
    states = rs.RunStates(str(rd))
    counts = states.counts()
    assert counts.get(rs.CUT_SHORT, 0) >= 1, counts
    assert "cut short" in states.summary().lower(), states.summary()


def test_the_gate_prints_a_cut_short_phase_as_a_warning_and_does_not_fail_the_run(tmp_path):
    rd = tmp_path / "results" / "run"
    (rd / "meta" / "phases").mkdir(parents=True)
    (rd / "meta" / "phases" / "late_fed_scanners.json").write_text(json.dumps({
        "phase": "late_fed_scanners",
        "status": "ok",
        "states": {"dalfox": "cut_short", "corsy": "findings", "crlfuzz": "empty"},
        "states_why": {"dalfox": CUT},
        "cut_short": {"dalfox": CUT},
    }))
    warnings = pg.cut_short_report(rd)
    assert warnings, "a cut short phase produced no warning for the reader"
    assert any(CUT in w for w in warnings), warnings
    # It is a warning, not an error: the stage declared its truncation.
    assert not any("late_fed_scanners" in e for e in pg.phase_integrity_errors(rd)), pg.phase_integrity_errors(rd)

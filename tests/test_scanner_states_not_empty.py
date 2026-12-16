"""An empty findings file is not one fact, it is four - and only the tool can say which.

Run 49736963090, 2026-12-16: corsy printed " - No valid URLs to test." over a 23-URL feed in 107 ms
and the stage was recorded "empty - a real result over a non-empty input"; crlfuzz printed its
banner and stopped after 55 ms over 40 URLs, same word; dalfox ran 28 minutes, died with a Go panic,
and got the same word. All three were clean readings about CORS, CRLF and XSS that the run never
established.

These tests pin the four states the guard now has to tell apart: error (the tool exited non-zero),
refused (the tool said it tested nothing), empty (it ran over a non-empty input and found nothing),
findings. An empty file alone must never produce the word empty.
"""
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import input_guard as ig  # noqa: E402


def a_run(tmp_path: Path, out_lines: int = 0) -> Path:
    rd = tmp_path / "results" / "run"
    (rd / "feed").mkdir(parents=True)
    (rd / "targeted").mkdir(parents=True)
    (rd / "meta").mkdir(parents=True)
    (rd / "feed" / "corsy_urls.txt").write_text("".join(f"https://a.example/{i}\n" for i in range(23)))
    if out_lines:
        (rd / "targeted" / "corsy_findings.txt").write_text("x\n" * out_lines)
    ig.append_ledger(rd, {"schema": ig.SCHEMA, "kind": "check", "ts": "2026-12-16T11:00:11Z",
                          "stage": "late_scanners/corsy", "status": "ok", "unit": "feed URLs",
                          "input": "feed/corsy_urls.txt", "inputs": [{"count": 23}]})
    return rd


def result(rd: Path, *extra: str) -> str:
    cp = subprocess.run([sys.executable, str(REPO / "scripts" / "input_guard.py"), "result",
                         "--results-dir", str(rd), "--stage", "late_scanners/corsy",
                         "--output", str(rd / "targeted" / "corsy_findings.txt"), *extra],
                        capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    return cp.stdout.strip()


def test_a_tool_that_exited_non_zero_is_an_error_not_an_empty(tmp_path):
    line = result(a_run(tmp_path), "--tool-exit", "2")
    assert line.startswith("❌"), line
    assert "empty" not in line.lower(), "a crashed tool was called empty: %s" % line
    assert "2" in line and "23" in line


def test_a_tool_that_said_it_tested_nothing_is_refused_and_its_sentence_is_quoted(tmp_path):
    said = "    \n ＣＯＲＳＹ  {v1.0-beta}\n\n - No valid URLs to test.\n"
    line = result(a_run(tmp_path), "--tool-exit", "0", "--tool-said", said)
    assert line.startswith("⛔"), line
    assert "No valid URLs to test." in line, "the tool's own sentence must be carried: %s" % line
    assert "0 of 23" in line


def test_a_tool_that_ran_clean_over_a_non_empty_input_and_found_nothing_is_empty(tmp_path):
    line = result(a_run(tmp_path), "--tool-exit", "0", "--tool-said", "scan finished: 0 issues")
    assert line.startswith("✅") and "empty - a real result over a non-empty input" in line, line


def test_findings_are_findings(tmp_path):
    line = result(a_run(tmp_path, out_lines=2), "--tool-exit", "0", "--tool-said", "")
    assert "2 findings over 23 feed URLs" in line, line

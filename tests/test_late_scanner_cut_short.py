"""`cut_short` is a fifth state, and it is not `empty`, not `error` and not `pass`.

The late-fed scanners had four states (not_run / error / refused / empty / findings). A tool stopped at
its budget has exited non-zero - `timeout` returns 124 - so on the old vocabulary it would have been
recorded `error`, which says the tool broke. It did not break: it ran out of the time the run gave it,
and the honest record says how much of the feed it covered before that.

Everything here fails on the version that ran on 2026-12-17, where there was no budget to begin with
and the only possible outcome of a slow dalfox was a step killed at its 40-minute ceiling.
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import late_scanner_states as lss  # noqa: E402

SCRIPT = REPO / "scripts" / "run_late_fed_scanners.sh"


def test_a_cut_tool_is_cut_short_and_carries_its_sentence():
    state, why = lss.classify(124, "", 0, 4000, 720000,
                              cut="cut short at 12.0 minutes over 240 of 4000 feed URLs")
    assert state == "cut_short", state
    assert why == "cut short at 12.0 minutes over 240 of 4000 feed URLs", why


def test_cut_short_is_not_error_even_though_the_kill_exits_124():
    assert lss.classify(124, "killed", 0, 4000, 720000, cut="cut short at 12.0 minutes over 240 of 4000 feed URLs")[0] \
        == "cut_short"


def test_cut_short_is_not_empty_even_when_it_wrote_no_findings():
    state, _why = lss.classify(0, "", 0, 40, 600000, cut="cut short at 10.0 minutes over 0 of 40 feed URLs")
    assert state == "cut_short", state


def test_a_tool_that_never_ran_is_not_run_rather_than_cut_short():
    state, _why = lss.classify(124, "", 0, 40, 0, not_run=True,
                               cut="cut short at 10.0 minutes over 0 of 40 feed URLs")
    assert state == "not_run", state


def a_tree(tmp_path: Path, cut: dict | None) -> Path:
    rd = tmp_path / "results" / "run"
    for d in ("feed", "targeted", "meta/phases", "meta/cut"):
        (rd / d).mkdir(parents=True, exist_ok=True)
    (rd / "feed" / "dalfox_urls.txt").write_text("".join("https://a.example/%d\n" % i for i in range(4000)))
    (rd / "feed" / "corsy_urls.txt").write_text("https://a.example/1\n")
    (rd / "feed" / "crlf_urls.txt").write_text("https://a.example/2\n")
    (rd / "targeted" / "corsy_findings.txt").write_text("one\n")
    if cut:
        (rd / "meta" / "cut" / "dalfox.json").write_text(json.dumps(cut))
    return rd


def test_the_phase_record_names_the_cut_with_both_numbers(tmp_path):
    rd = a_tree(tmp_path, {"state": "cut_short", "minutes": 12.0, "urls_done": 240, "urls_total": 4000,
                           "message": "cut short at 12.0 minutes over 240 of 4000 feed URLs"})
    env = {"DF_RC": "124", "DF_MS": "720000", "CY_RC": "0", "CY_MS": "5000", "CF_RC": "0", "CF_MS": "4000"}
    summary = lss.build(rd, env)
    assert summary["states"]["dalfox"] == "cut_short", summary["states"]
    assert "240 of 4000" in summary["states_why"]["dalfox"], summary["states_why"]
    assert summary["cut_short"]["dalfox"].startswith("cut short at 12.0 minutes"), summary.get("cut_short")


def test_the_one_line_the_step_states_carries_the_cut_and_its_fraction(tmp_path):
    rd = a_tree(tmp_path, {"state": "cut_short", "minutes": 12.0, "urls_done": 240, "urls_total": 4000,
                           "message": "cut short at 12.0 minutes over 240 of 4000 feed URLs"})
    env = {"DF_RC": "124", "DF_MS": "720000", "CY_RC": "0", "CY_MS": "5000", "CF_RC": "0", "CF_MS": "4000"}
    lss.write(rd, lss.build(rd, env))
    line = (rd / "meta" / "phases" / "late_fed_scanners.line").read_text().strip()
    assert "dalfox=cut_short(12.0m, 240/4000 URLs)" in line, line
    assert "corsy=findings(1)" in line, line
    # The old statement reported what was installed. Presence is not coverage.
    assert "present" not in line, line


def a_run(tmp_path: Path) -> Path:
    rd = tmp_path / "results" / "1-1"
    for d in ("feed", "targeted", "logs", "meta/phases", ".tmp"):
        (rd / d).mkdir(parents=True, exist_ok=True)
    (rd / "feed" / "dalfox_urls.txt").write_text("".join("https://a.example/?q=%d\n" % i for i in range(400)))
    (rd / "feed" / "corsy_urls.txt").write_text("https://a.example/1\n")
    (rd / "feed" / "crlf_urls.txt").write_text("https://a.example/x\n")
    (rd / "feed" / "arjun_endpoints.txt").write_text("")
    return rd


def stub(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def test_a_slow_dalfox_ends_cut_short_and_the_script_still_succeeds(tmp_path):
    """The stage declares its truncation; the step does not die, so the run keeps its other results."""
    rd = a_run(tmp_path)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub(bindir, "dalfox", "sleep 30\n")          # never finishes inside the budget
    stub(bindir, "crlfuzz", "echo banner\nexit 0\n")
    corsy = tmp_path / "corsy_stub.py"
    corsy.write_text("import sys\nsys.stdin.read()\nprint(' - 1 URLs')\n")
    env = dict(os.environ)
    env.update({"PATH": str(bindir) + ":" + env.get("PATH", ""), "LATE_FED_SKIP_FEEDS": "1",
                "CORSY_PY": str(corsy), "TARGET": "a.example",
                "SCAN_USER_AGENT": "harness-test/1.0 (+https://example.invalid/contact)",
                "LATE_DAFOX_BUDGET_S": "1", "LATE_DAFOX_CHUNK": "100"})
    cp = subprocess.run(["bash", str(SCRIPT), str(rd), "a.example"], env=env,
                        capture_output=True, text=True, timeout=180)
    assert cp.returncode == 0, (cp.returncode, cp.stdout[-2000:], cp.stderr[-2000:])
    phase = json.loads((rd / "meta" / "phases" / "late_fed_scanners.json").read_text())
    assert phase["states"]["dalfox"] == "cut_short", phase["states"]
    why = phase["states_why"]["dalfox"]
    assert "cut short at" in why and " of 400 feed URLs" in why, why
    line = (rd / "meta" / "phases" / "late_fed_scanners.line").read_text().strip()
    assert "dalfox=cut_short(" in line and "/400 URLs" in line, line
    # and the truncation is on the bounded-call record too, not only in the phase file
    tsv = (rd / "logs" / "timeouts.tsv").read_text()
    assert "ABORTED" in tsv, tsv

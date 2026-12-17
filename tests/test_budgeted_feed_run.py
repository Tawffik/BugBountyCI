"""A scanner stopped at a budget is a declared truncation, never a completed scan.

Run 50057082301, 2026-12-17: step 50 "Late fed scanners" sat on dalfox for 28 minutes with no per-tool
cap. The only bound on it was the step's own `timeout-minutes: 40`, and a kill there would have taken
the whole stage with it: no stage result, no phase statement, and a run that reddened at the Phase
Failure Gate for a reason that is not about the target.

The fix is a budget, and these tests exist because a budget on its own is the same defect in a new
place. A tool stopped at 12 minutes has not scanned the feed, and "cut short" without the numbers is a
quiet lie. So the driver must say, in one sentence, both how long it ran and how much of the feed it
covered: `cut short at 12.0 minutes over 240 of 4000 feed URLs`.
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DRIVER = REPO / "scripts" / "budgeted_feed_run.py"


def a_feed(tmp_path: Path, n: int) -> Path:
    feed = tmp_path / "feed.txt"
    feed.write_text("".join("https://a.example/%d\n" % i for i in range(n)))
    return feed


def stub(tmp_path: Path, name: str, body: str) -> Path:
    p = tmp_path / "bin" / name
    p.parent.mkdir(exist_ok=True)
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def drive(tmp_path: Path, feed: Path, budget: float, chunk: int, cmd: list[str], *extra: str):
    out = tmp_path / "out.txt"
    kv = tmp_path / "run.env"
    js = tmp_path / "run.json"
    argv = [sys.executable, str(DRIVER), "--feed", str(feed), "--out", str(out),
            "--label", "dalfox", "--budget-seconds", str(budget), "--chunk-size", str(chunk),
            "--json-out", str(js), "--kv-file", str(kv), *extra, "--", *cmd]
    cp = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    payload = json.loads(cp.stdout.strip().splitlines()[-1]) if cp.stdout.strip() else {}
    return cp, payload, out, kv, js


def test_a_tool_that_finishes_inside_its_budget_is_complete(tmp_path):
    feed = a_feed(tmp_path, 5)
    cp, payload, out, _kv, js = drive(
        tmp_path, feed, budget=30, chunk=2,
        cmd=["/bin/sh", "-c", 'while read -r u; do echo "$u"; done < "$1" > "$2"', "_", "{chunk}", "{out}"])
    assert cp.returncode == 0, cp.stderr
    assert payload["state"] == "complete", payload
    assert payload["urls_done"] == 5 and payload["urls_total"] == 5, payload
    assert payload["message"] == "", "a complete run has nothing to declare: %r" % payload["message"]
    assert len(out.read_text().splitlines()) == 5
    assert json.loads(js.read_text())["state"] == "complete"


def test_a_tool_that_exceeds_its_budget_is_cut_short_with_both_numbers(tmp_path):
    feed = a_feed(tmp_path, 400)
    slow = stub(tmp_path, "slow", "sleep 30\n")
    cp, payload, _out, kv, _js = drive(tmp_path, feed, budget=1, chunk=100, cmd=[str(slow)])
    assert cp.returncode == 4, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["state"] == "cut_short", payload
    assert payload["urls_done"] == 0 and payload["urls_total"] == 400, payload
    msg = payload["message"]
    assert msg.startswith("cut short at "), msg
    assert " minutes over 0 of 400 feed URLs" in msg, msg
    assert "cut_short" in kv.read_text() or "STATE=cut_short" in kv.read_text(), kv.read_text()


def test_the_fraction_counts_only_the_chunks_that_finished(tmp_path):
    """Some chunks finish and one is killed. The count is of finished chunks, and the merged output
    holds exactly those - a killed chunk's partial output covers an unknown share of its URLs and is
    not coverage."""
    feed = a_feed(tmp_path, 400)
    per_chunk = stub(tmp_path, "perchunk",
                     'sleep 0.5\ncat "$1" > "$2"\n')
    cp, payload, out, _kv, _js = drive(tmp_path, feed, budget=1.3, chunk=100, cmd=[str(per_chunk), "{chunk}", "{out}"])
    assert cp.returncode == 4, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["state"] == "cut_short", payload
    done = payload["urls_done"]
    assert 0 < done < 400, payload
    assert done % 100 == 0, "coverage is counted in whole chunks: %r" % payload
    assert "over %d of 400 feed URLs" % done in payload["message"], payload["message"]
    assert len(out.read_text().splitlines()) == done, "a killed chunk's partial output is not coverage"


def test_a_cut_short_never_reads_as_a_completed_scan(tmp_path):
    feed = a_feed(tmp_path, 40)
    slow = stub(tmp_path, "slow", "sleep 30\n")
    _cp, payload, _out, _kv, _js = drive(tmp_path, feed, budget=0.5, chunk=10, cmd=[str(slow)])
    assert payload["state"] != "complete"
    assert "cut short" in payload["message"]
    assert " of 40 feed URLs" in payload["message"]


def test_the_chunk_can_be_fed_on_stdin_for_a_tool_that_ignores_its_file_flag(tmp_path):
    feed = a_feed(tmp_path, 6)
    reader = stub(tmp_path, "reader", 'cat > "$1"\n')
    cp, payload, out, _kv, _js = drive(tmp_path, feed, 30, 4, [str(reader), "{out}"], "--feed-on-stdin")
    assert cp.returncode == 0, (cp.returncode, cp.stderr)
    assert payload["state"] == "complete", payload
    assert len(out.read_text().splitlines()) == 6


def test_a_transform_turns_each_chunks_raw_output_into_the_lines_that_are_merged(tmp_path):
    feed = a_feed(tmp_path, 4)
    # Writes JSON per chunk; the transform flattens it, so the merged file holds lines, not blobs.
    writer = stub(tmp_path, "writer", 'printf \'{"found": "%s"}\\n\' "$(wc -l < "$1")" > "$2"\n')
    flat = stub(tmp_path, "flat", 'python3 -c \'import json,sys;d=json.load(open(sys.argv[1]));print(d["found"])\' "$1"\n')
    cp, payload, out, _kv, _js = drive(
        tmp_path, feed, 30, 2, [str(writer), "{chunk}", "{out}"], "--transform", str(flat) + " {out}")
    assert cp.returncode == 0, (cp.returncode, cp.stderr)
    assert payload["state"] == "complete", payload
    assert out.read_text().splitlines() == ["2", "2"], out.read_text()


def test_an_aborted_chunk_is_recorded_in_the_bounded_call_ledger(tmp_path):
    feed = a_feed(tmp_path, 20)
    slow = stub(tmp_path, "slow", "sleep 30\n")
    tsv = tmp_path / "logs" / "timeouts.tsv"
    tsv.parent.mkdir()
    _cp, payload, _out, _kv, _js = drive(tmp_path, feed, 0.5, 10, [str(slow)], "--timeouts-tsv", str(tsv))
    assert payload["state"] == "cut_short"
    rows = [l.split("\t") for l in tsv.read_text().splitlines() if l.strip()]
    assert rows and rows[-1][4] == "ABORTED", rows


def test_a_tool_that_fails_outside_the_budget_is_an_error_not_a_truncation(tmp_path):
    feed = a_feed(tmp_path, 4)
    broken = stub(tmp_path, "broken", "echo 'panic: close of closed channel' >&2\nexit 2\n")
    cp, payload, _out, _kv, _js = drive(tmp_path, feed, budget=30, chunk=2, cmd=[str(broken)])
    assert cp.returncode == 2, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["state"] == "error", payload
    assert payload["tool_exit"] == 2


def test_an_empty_feed_is_not_a_run(tmp_path):
    feed = a_feed(tmp_path, 0)
    cp, payload, _out, _kv, _js = drive(tmp_path, feed, budget=30, chunk=10, cmd=["/bin/true"])
    assert cp.returncode == 3, (cp.returncode, cp.stdout, cp.stderr)
    assert payload["state"] == "no_feed", payload

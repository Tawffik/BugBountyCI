"""A tool killed at its timeout must not read the same as a tool that found nothing.

Run 49539146847: the cloud-origin stage ran exactly 300 seconds - CloudFail's own cap -
was killed at the wall, `|| true` swallowed the 124, and GitHub recorded SUCCESS. The
only thing that separates that from "ran and found nothing" is the exit code, and the
call site deleted it.

These tests pin the three outcomes bb_timeout records, and pin the rule that no bounded
call in the workflow skips it - because the next person to add `timeout 120 tool || true`
would otherwise recreate the same green tick.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "scripts" / "pipeline_lib.sh"
WF = REPO / ".github" / "workflows" / "zero-track-hunter.yml"

sys.path.insert(0, str(REPO / "scripts"))


def run_bounded(tmp_path, secs, cmd):
    rd = tmp_path / "results"
    script = (
        f'. "{LIB}"\n'
        f'BB_RD="{rd}"\n'
        f'BB_PHASE="test-phase"\n'
        f'bb_timeout {secs} {cmd}\n'
        'echo "rc=$?"\n'
    )
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    tsv = rd / "logs" / "timeouts.tsv"
    rows = [l.split("\t") for l in tsv.read_text().splitlines()] if tsv.exists() else []
    return out, rows


def test_killed_at_the_cap_records_aborted(tmp_path):
    out, rows = run_bounded(tmp_path, 1, "sleep 5")
    assert "rc=124" in out.stdout, out.stdout + out.stderr
    assert rows and rows[0][4] == "ABORTED", rows
    assert rows[0][0] == "test-phase"
    assert int(rows[0][2]) >= 1


def test_a_clean_exit_records_ok(tmp_path):
    out, rows = run_bounded(tmp_path, 5, "true")
    assert "rc=0" in out.stdout
    assert rows and rows[0][4] == "OK", rows


def test_a_failure_that_is_not_a_timeout_records_failed(tmp_path):
    out, rows = run_bounded(tmp_path, 5, "sh -c 'exit 3'")
    assert "rc=3" in out.stdout
    assert rows and rows[0][4] == "FAILED", rows


def test_stdout_and_exit_code_pass_through_unchanged(tmp_path):
    out, _ = run_bounded(tmp_path, 5, "sh -c 'echo payload-line'")
    assert "payload-line" in out.stdout
    assert "rc=0" in out.stdout


def test_the_gate_counts_aborted_calls_and_says_so(tmp_path):
    import phase_gate

    rd = tmp_path
    (rd / "logs").mkdir()
    (rd / "logs" / "timeouts.tsv").write_text(
        "cloud_origin\t300\t300\t124\tABORTED\tpython3 -m cloudfail -t 127.0.0.1\n"
        "subdomain_enum\t180\t12\t0\tOK\t subfinder -d x\n"
    )
    warnings, line = phase_gate.bounded_call_report(rd)
    assert "1 ABORTED" in line, line
    assert len(warnings) == 1 and "cloud_origin" in warnings[0]


def test_a_missing_record_is_named_rather_than_assumed_clean(tmp_path):
    import phase_gate

    warnings, line = phase_gate.bounded_call_report(tmp_path)
    assert "missing" in line, line
    assert warnings == []


def test_no_bounded_call_in_the_workflow_skips_the_recorder():
    """The can-fail check: a bare `timeout N cmd || true` here would recreate the defect."""
    offenders = []
    for i, line in enumerate(WF.read_text().splitlines(), 1):
        if line.strip().startswith("#"):
            continue
        if re.search(r"(?<![\w-])timeout (?=\d+ )", line):
            offenders.append(f"line {i}: {line.strip()[:100]}")
    assert not offenders, "bounded tool calls that do not record their outcome:\n" + "\n".join(offenders)


def test_every_step_that_uses_bb_timeout_sources_the_library():
    text = WF.read_text().splitlines()
    step = None
    offenders = []
    for i, line in enumerate(text, 1):
        m = re.match(r'\s*- name: "(.*)"', line)
        if m:
            step = (m.group(1), i)
        if "bb_timeout " in line and not line.strip().startswith("#"):
            start = step[1] if step else 1
            segment = "\n".join(text[start:i])
            if "pipeline_lib.sh" not in segment:
                offenders.append(f"{step[0] if step else '?'} line {i}")
    assert not offenders, "bb_timeout used where the library is not sourced (exit 127):\n" + "\n".join(offenders)

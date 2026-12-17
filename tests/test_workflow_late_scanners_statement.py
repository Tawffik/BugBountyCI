"""The step's own statement said what was installed, not what ran.

On 50057082301 the statement for the late-fed scanners was

    late_scanners dalfox=present corsy=present crlfuzz=present

which is true of a run where all three sat in the toolchain and dalfox was cut at its budget, and true
of a run where none of them touched the target. Presence is not coverage, and a statement that cannot
tell those two runs apart is a green tick over an unmeasured stage.

The statement now comes from the phase record: the same sentence the phase file carries, with the
states and, for a cut, the fraction of the feed that was covered.
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"


def step_block() -> list[str]:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(lines)
                 if re.match(r"^      - name: .*Late fed scanners", l))
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^      - name: ", lines[i]))
    return lines[start:end]


def test_the_statement_no_longer_reports_what_is_installed():
    # Comments are allowed to quote the old sentence; what must not carry it is a line that runs.
    running = "\n".join(l for l in step_block() if not l.strip().startswith("#"))
    assert "=present" not in running, "the statement still reports installation rather than coverage:\n" + running
    assert "phase_statement" in running


def test_the_statement_reads_the_line_the_phase_record_writes():
    block = "\n".join(step_block())
    assert "late_fed_scanners.line" in block, block


def test_the_requirement_is_still_the_last_non_blank_line_of_the_block():
    block = [l for l in step_block() if l.strip()]
    assert "phase_require_statement" in block[-1], block[-3:]
    assert block[-1].strip().startswith('phase_require_statement "$RD" "late_scanners"'), block[-1]


def test_the_placement_check_the_estate_already_runs_does_not_name_this_step():
    """The tree has six witness violations of its own, none of them this step. What this test pins is
    that the statement edit did not add a seventh."""
    import subprocess
    import sys
    cp = subprocess.run([sys.executable, str(REPO / "scripts" / "check_phase_witness_placement.py")],
                        capture_output=True, text=True, cwd=str(REPO))
    offenders = [l for l in cp.stdout.splitlines() if "Late fed scanners" in l]
    assert not offenders, offenders

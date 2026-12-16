"""A step allowed to fail must make its failure visible.

79 steps in the workflow carry `continue-on-error: true` and the phase gate reads only
`logs/phase_failures.txt`, which 9 of them write. The other 70 could die with a green tick
and nothing in the record. This test publishes the number (docs/CONTINUE-ON-ERROR.md, which
`scripts/continue_on_error_ledger.py` generates) and refuses silent drift, and its planted
cases prove the rule refuses the shapes that hide a failure.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
LEDGER = REPO / "docs" / "CONTINUE-ON-ERROR.md"


def invisible_steps(workflow_text: str) -> list[str]:
    """Steps with continue-on-error whose failure would leave no trace."""
    data = yaml.safe_load(workflow_text)
    steps = data["jobs"]["full_scan"]["steps"]
    out = []
    for step in steps:
        if step.get("continue-on-error") is not True:
            continue
        run = step.get("run", "") or ""
        if "phase_failures" in run:
            continue
        # the marker has to say something: `# allowed-failure:` with nothing after it is
        # the same as no reason at all
        if re.search(r"#\s*allowed-failure:[^\S\n]*\S", run):
            continue
        out.append(str(step.get("name", "")))
    return out


def test_the_rule_refuses_the_shapes_that_hide_a_failure():
    def wf(steps_yaml: str) -> str:
        return ("name: probe\non:\n  workflow_dispatch:\njobs:\n  full_scan:\n"
                "    runs-on: ubuntu-latest\n    steps:\n" + steps_yaml)

    silent = wf("      - name: silent\n        continue-on-error: true\n        run: exit 1\n")
    empty_reason = wf("      - name: empty-reason\n        continue-on-error: true\n"
                      "        run: |\n          # allowed-failure:\n          exit 1\n")
    recorded = wf("      - name: recorded\n        continue-on-error: true\n"
                  "        run: |\n          exit 1 || echo \"name: x\" >> $RD/logs/phase_failures.txt\n")
    justified = wf("      - name: justified\n        continue-on-error: true\n"
                   "        run: |\n          # allowed-failure: optional scanner, absence is a result\n          exit 1\n")
    assert invisible_steps(silent) == ["silent"], "a silent step was accepted"
    assert invisible_steps(empty_reason) == ["empty-reason"], (
        "a step whose only reason is a bare marker was accepted; the marker has to say "
        "something")
    assert invisible_steps(recorded) == [], "a step that records its failure was refused"
    assert invisible_steps(justified) == [], "a step with a written reason was refused"


def test_the_published_ledger_matches_the_workflow():
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "continue_on_error_ledger.py"), "--check"],
        cwd=str(REPO), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert LEDGER.is_file()


def test_the_ledger_names_its_source():
    text = LEDGER.read_text(encoding="utf-8")
    assert "continue_on_error_ledger.py" in text, "the ledger does not name its generator"
    assert "unrecorded: " in text, "the ledger does not publish the count"

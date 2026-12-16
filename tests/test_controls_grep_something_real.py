"""A control that greps for a string must be grepping a file that still has it.

On 2026-12-15 commit 923fcb7 moved the health report's `not_configured by cause` line out of the workflow and into
`scripts/pipeline_health_report.sh`, because a step over 21,000 characters is not a workflow. The lab positive control
kept grepping the workflow for it, so it went red on the next push and stayed red: on 2026-12-16 runs 49681594142 and
49682257074 both died on "the health artefact no longer names the cause of a not_configured phase" while the line was
sitting in the script. A control that is red for a reason unrelated to what it checks is worse than no control, because
its red stops being read.

This is the instrument for that class: every static `grep -q '<literal>' <path>` in a workflow is resolved, and the
literal has to be in the file it names.
"""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO / ".github" / "workflows"
GREP = re.compile(r"grep\s+-q\s+'([^']+)'\s+([A-Za-z0-9_./-]+)")


def stale_greps(workflow_dir: Path, root: Path) -> list[str]:
    """Every `grep -q 'literal' path` whose literal is not in that path. Dynamic paths are skipped, not guessed."""
    problems = []
    for wf in sorted(workflow_dir.glob("*.yml")):
        text = wf.read_text(encoding="utf-8", errors="replace")
        for literal, path in GREP.findall(text):
            if path.startswith("/") or "$" in path:
                continue  # a runtime path: this check cannot judge it, and guessing would be worse than skipping
            target = root / path
            if not target.is_file():
                problems.append(f"{wf.name}: greps {path}, which does not exist")
                continue
            if literal not in target.read_text(encoding="utf-8", errors="replace"):
                problems.append(f"{wf.name}: greps {path} for {literal!r}, which is not in it")
    return problems


def test_every_control_greps_something_that_is_there():
    problems = stale_greps(WORKFLOWS, REPO)
    assert not problems, "\n".join(problems)


def test_the_checker_fires_on_a_control_that_greps_a_file_that_moved(tmp_path):
    """The planted case: the exact shape of the defect, so the instrument is known to be on."""
    wf = tmp_path / "wf"
    wf.mkdir()
    (wf / "control.yml").write_text(
        "steps:\n  - run: |\n      grep -q 'not_configured by cause: tooling' .github/workflows/zero-track-hunter.yml\n",
        encoding="utf-8")
    root = tmp_path / "repo"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "zero-track-hunter.yml").write_text("jobs: {}\n", encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "pipeline_health_report.sh").write_text(
        'print("**not_configured by cause: tooling %d**")\n', encoding="utf-8")
    problems = stale_greps(wf, root)
    assert problems and "not_configured by cause: tooling" in problems[0], problems

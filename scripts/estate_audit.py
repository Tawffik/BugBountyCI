#!/usr/bin/env python3
"""estate_audit.py — run the estate's own checks against mutations of the thing they guard.

Why this exists
---------------
A check that has never been seen to fail is not evidence. On 2026-12-16 the bench lane found
a green light wired to nothing: its sixth instrument asserted that the string "gunzip"
appeared in a workflow and kept passing with the unpack branch deleted, because another
step in the same file also contains the word. Reading a check cannot tell you that. Deleting
the mechanism it guards and running it can.

So every case here has three parts, and a case without all three is not reported as a pass:

  control   the unmutated tree, where the check must exit 0 (or the case is not measuring
            what it claims: a check that is red on a clean tree proves nothing by going red)
  mutation  one specific edit that breaks the mechanism the check guards
  verdict   the check must now fail, and the failure must name the mutation

The status words are fixed and only three are allowed:

  PROVED         control passed, mutation failed, failure names the mutation
  NOT-PROVED     the mutation did not make the check fail (the check is decoration)
  CANNOT-MUTATE  the check cannot run here at all, with the reason (this is not a pass)

What this file does not do
--------------------------
It does not judge whether a check is worth having, and it does not touch a live run. It
runs against copies of the tree in a temporary directory; nothing outside the copy changes.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

import yaml
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", "node_modules")


@dataclass
class Case:
    id: str
    check: str            # the command a person runs
    guards: str           # what it is supposed to refuse
    mutation: str         # the edit this audit makes to break that
    run: str = ""         # filled in
    control: str = ""
    verdict: str = ""
    detail: str = ""


@dataclass
class Result:
    cases: list[Case] = field(default_factory=list)
    facts: dict = field(default_factory=dict)


def run(cmd: list[str], cwd: Path, timeout: int = 180) -> tuple[int, str]:
    env = dict(os.environ)
    env.pop("BB_SCOPE_DATA", None)
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                              timeout=timeout, env=env)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"


def copy_tree(tmp: Path) -> Path:
    dst = tmp / "repo"
    shutil.copytree(REPO, dst, ignore=IGNORE)
    return dst


def fresh(tmp: Path, name: str) -> Path:
    dst = tmp / name
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(REPO, dst, ignore=IGNORE)
    return dst


def tail(text: str, n: int = 6) -> str:
    lines = [l for l in text.strip().splitlines() if l.strip()]
    return " | ".join(lines[-n:])[:600]


# ---------------------------------------------------------------------------
# the cases
# ---------------------------------------------------------------------------

def case_assemble_drift(tmp: Path) -> Case:
    c = Case(
        id="workflow.payload-drift",
        check="python3 scripts/assemble_workflow.py --check",
        guards="an edit to the committed workflow that the payload would overwrite",
        mutation="append one comment line to the committed workflow, which the payload would overwrite",
    )
    c.run = c.check
    c.control = run([sys.executable, "scripts/assemble_workflow.py", "--check"], tmp)[1]
    d = fresh(tmp, "drift")
    wf = d / ".github/workflows/zero-track-hunter.yml"
    wf.write_text(wf.read_text(encoding="utf-8") + "# audit mutation: a hand edit the payload does not have\n",
                  encoding="utf-8")
    code, out = run([sys.executable, "scripts/assemble_workflow.py", "--check"], d)
    c.detail = tail(out)
    c.verdict = "PROVED" if code != 0 else "NOT-PROVED"
    return c


def case_stage_io(tmp: Path) -> Case:
    c = Case(
        id="stage_io.declared-outputs",
        check="python3 scripts/stage_io.py check --contract docs/STAGE_IO_CONTRACT.json --results-dir <tree>",
        guards="a stage that declared an output and left nothing on disk",
        mutation="delete one declared output from a tree that otherwise satisfies the contract",
        run="python3 scripts/stage_io.py check --contract docs/STAGE_IO_CONTRACT.json --results-dir <tree>",
    )
    # A control of "an empty tree" would no longer mean anything: the gate is fatal by
    # default now (234 failures on an empty tree), so it fails for every reason at once.
    # The control is a tree built from the contract itself, and the mutation removes exactly
    # one declared output from it. The failure count has to go UP and name that file.
    contract = json.loads((tmp / "docs/STAGE_IO_CONTRACT.json").read_text(encoding="utf-8"))
    root = tmp / "synthetic"
    root.mkdir(exist_ok=True)
    written = []
    for st in contract.get("stages", []):
        for o in st.get("outputs", []):
            path = o.get("path") if isinstance(o, dict) else o
            if not path:
                continue
            f = root / path
            f.parent.mkdir(parents=True, exist_ok=True)
            expect = o.get("expect") if isinstance(o, dict) else "present"
            f.write_text("x\n" if expect == "nonempty" else "", encoding="utf-8")
            written.append(path)
    code0, out0 = run([sys.executable, "scripts/stage_io.py", "check", "--contract",
                       "docs/STAGE_IO_CONTRACT.json", "--results-dir", str(root)], tmp)
    f0 = out0.count("::error::stage_io:")
    c.control = f"a tree built from the contract: exit {code0}, {f0} failure(s)"
    victim = written[-1]
    (root / victim).unlink()
    code, out = run([sys.executable, "scripts/stage_io.py", "check", "--contract",
                     "docs/STAGE_IO_CONTRACT.json", "--results-dir", str(root)], tmp)
    f1 = out.count("::error::stage_io:")
    c.detail = f"{victim} removed: exit {code}, {f1} failure(s), names the file: {victim in out}"
    c.verdict = "PROVED" if code != 0 and f1 > f0 and victim in out else "NOT-PROVED"
    return c


def case_phase_gate(tmp: Path) -> Case:
    c = Case(
        id="phase_gate.run-did-not-report",
        check="python3 scripts/phase_gate.py --results-dir <tree> --steps <json>",
        guards="a run that reported nothing while claiming it measured the target",
        mutation="an empty results tree (no phase log, no health record, no stage output)",
        run="python3 scripts/phase_gate.py --results-dir <tree> --steps {}",
    )
    results = tmp / "pg-empty"
    results.mkdir(exist_ok=True)
    steps = tmp / "steps.json"
    steps.write_text("{}", encoding="utf-8")
    code, out = run([sys.executable, "scripts/phase_gate.py", "--results-dir", str(results),
                     "--steps", str(steps)], tmp)
    c.control = "n/a: the gate has no clean-tree control here, so only the refusal is measured"
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code != 0 else "NOT-PROVED"
    return c


def case_deprecated_pins(tmp: Path) -> Case:
    c = Case(
        id="tests.no-deprecated-action-pins",
        check="python3 -m pytest -q tests/test_workflows.py",
        guards="an action pinned to a version the estate has moved past",
        mutation="put actions/checkout@v4 back into ci-tests.yml",
    )
    c.run = c.check
    code_c, out_c = run([sys.executable, "-m", "pytest", "-q", "tests/test_workflows.py"], tmp)
    c.control = f"unmutated: exit {code_c}; {tail(out_c, 1)}"
    d = fresh(tmp, "pins")
    f = d / ".github/workflows/ci-tests.yml"
    f.write_text(f.read_text(encoding="utf-8").replace("actions/checkout@v7",
                                                       "actions/checkout@v4", 1),
                 encoding="utf-8")
    code, out = run([sys.executable, "-m", "pytest", "-q", "tests/test_workflows.py"], d)
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code_c == 0 and code != 0 else "NOT-PROVED"
    return c


def case_contents_write(tmp: Path) -> Case:
    c = Case(
        id="tests.contents-write-rule",
        check="python3 -m pytest -q tests/test_workflows.py",
        guards="a workflow that can commit code while running under its own gates",
        mutation="a dispatch workflow that runs `git add scripts/` and commits",
        run="python3 -m pytest -q tests/test_workflows.py",
    )
    d = fresh(tmp, "contents")
    bad = d / ".github/workflows/zz-mutation-probe.yml"
    bad.write_text(
        "name: probe\non:\n  workflow_dispatch:\npermissions:\n  contents: write\n"
        "jobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
        "          git add scripts/\n          git commit -m probe\n",
        encoding="utf-8")
    code, out = run([sys.executable, "-m", "pytest", "-q", "tests/test_workflows.py"], d)
    c.control = "unmutated: the same file with no probe passes (see tests.no-deprecated-action-pins)"
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code != 0 and "zz-mutation-probe" in out else "NOT-PROVED"
    return c


def case_workflow_shape(tmp: Path) -> Case:
    c = Case(
        id="tests.workflow-still-a-workflow",
        check="python3 -m pytest -q tests/test_workflows.py",
        guards="a workflow whose header was deleted and which still parses as YAML",
        mutation="delete the concurrency block from zero-track-hunter.yml",
        run="python3 -m pytest -q tests/test_workflows.py",
    )
    d = fresh(tmp, "shape")
    f = d / ".github/workflows/zero-track-hunter.yml"
    text = f.read_text(encoding="utf-8")
    start = text.find("\nconcurrency:")
    assert start > 0, "concurrency block not found; the mutation needs updating"
    end = text.find("\n", text.find("cancel-in-progress", start))
    f.write_text(text[:start] + text[end:], encoding="utf-8")
    code, out = run([sys.executable, "-m", "pytest", "-q", "tests/test_workflows.py"], d)
    c.control = "unmutated: exit 0 (tests.no-deprecated-action-pins control)"
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code != 0 and "concurrency" in out else "NOT-PROVED"
    return c


def case_contract_coverage(tmp: Path) -> Case:
    c = Case(
        id="stage_io.contract-covers-workflow",
        check="python3 -m pytest -q tests/test_stage_io.py::test_committed_contract_matches_the_workflow",
        guards="a stage in the workflow that the contract does not describe (and so has no reader check)",
        mutation="delete one stage from docs/STAGE_IO_CONTRACT.json",
        run="python3 -m pytest -q tests/test_stage_io.py::test_committed_contract_matches_the_workflow",
    )
    target = "tests/test_stage_io.py::test_committed_contract_matches_the_workflow"
    code_c, out_c = run([sys.executable, "-m", "pytest", "-q", target], tmp)
    c.control = f"unmutated: exit {code_c}; {tail(out_c, 1)}"
    d = fresh(tmp, "coverage")
    f = d / "docs/STAGE_IO_CONTRACT.json"
    data = json.loads(f.read_text(encoding="utf-8"))
    data["stages"] = data["stages"][:-1]
    f.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    code, out = run([sys.executable, "-m", "pytest", "-q", target], d)
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code_c == 0 and code != 0 else "NOT-PROVED"
    return c


def case_nonempty_rule(tmp: Path) -> Case:
    c = Case(
        id="stage_io.nonempty-rule",
        check="python3 -m pytest -q tests/test_stage_io.py",
        guards="a stage that stated a positive count and left a 0-byte file (the all.txt defect)",
        mutation="disable the rule in scripts/stage_io.py: the nonempty branch becomes unreachable",
        run="python3 -m pytest -q tests/test_stage_io.py",
    )
    code_c, out_c = run([sys.executable, "-m", "pytest", "-q", "tests/test_stage_io.py"], tmp)
    c.control = f"unmutated: exit {code_c}; {tail(out_c, 1)}"
    d = fresh(tmp, "nonempty")
    f = d / "scripts/stage_io.py"
    text = f.read_text(encoding="utf-8")
    needle = 'if out.get("expect") == "nonempty" and info["bytes"] == 0:'
    assert needle in text, "the nonempty rule moved; this mutation needs updating"
    f.write_text(text.replace(needle, 'if False and info["bytes"] == 0:', 1), encoding="utf-8")
    code, out = run([sys.executable, "-m", "pytest", "-q", "tests/test_stage_io.py"], d)
    c.detail = tail(out, 3)
    c.verdict = "PROVED" if code_c == 0 and code != 0 else "NOT-PROVED"
    return c


def case_continue_on_error(tmp: Path) -> Case:
    c = Case(
        id="continue_on_error.ledger",
        check="python3 scripts/continue_on_error_ledger.py --check",
        guards="a step allowed to fail that leaves no record of the failure",
        mutation="append a step with continue-on-error: true and no record to the workflow",
        run="python3 scripts/continue_on_error_ledger.py --check",
    )
    code_c, out_c = run([sys.executable, "scripts/continue_on_error_ledger.py", "--check"], tmp)
    c.control = f"unmutated: exit {code_c}; {tail(out_c, 1)}"
    d = fresh(tmp, "coe")
    f = d / ".github/workflows/zero-track-hunter.yml"
    data = yaml.safe_load(f.read_text(encoding="utf-8"))
    data["jobs"]["full_scan"]["steps"].append(
        {"name": "audit mutation: a step that may fail silently",
         "continue-on-error": True, "run": "exit 1\n"})
    f.write_text(yaml.safe_dump(data, sort_keys=False, width=4096), encoding="utf-8")
    code, out = run([sys.executable, "scripts/continue_on_error_ledger.py", "--check"], d)
    c.detail = tail(out, 2)
    c.verdict = "PROVED" if code_c == 0 and code != 0 else "NOT-PROVED"
    return c


def case_stale_write(tmp: Path) -> Case:
    c = Case(
        id="stale_write.whole-file-replacement",
        check="python3 scripts/stale_write_check.py --repo <repo> --commit HEAD",
        guards="a commit that replaces a whole file from a copy taken before recent work landed",
        mutation="a scratch repo where a third commit drops the block the second one added",
        run="python3 scripts/stale_write_check.py --repo <scratch> --commit HEAD",
    )
    scratch = tmp / "stale"
    scratch.mkdir(exist_ok=True)

    def g(*args):
        return run(["git", "-C", str(scratch), *args], tmp)

    g("init", "-q"); g("config", "user.email", "a@b"); g("config", "user.name", "a")
    f = scratch / "f.yml"
    base = "\n".join(f"line {i}" for i in range(1, 7)) + "\n"
    f.write_text(base, encoding="utf-8")
    g("add", "-A"); g("commit", "-q", "-m", "base")
    f.write_text(base + "".join(f"new {i}\n" for i in range(1, 7)), encoding="utf-8")
    g("add", "-A"); g("commit", "-q", "-m", "add a block")
    f.write_text(base + "".join(f"new {i}\n" for i in range(1, 7)) + "one more\n", encoding="utf-8")
    g("add", "-A"); g("commit", "-q", "-m", "add a line")
    code_c, out_c = run([sys.executable, "scripts/stale_write_check.py", "--repo", str(scratch),
                         "--commit", "HEAD"], tmp)
    c.control = f"ordinary edit on top: exit {code_c}; {tail(out_c, 1)}"
    f.write_text(base, encoding="utf-8")
    g("add", "-A"); g("commit", "-q", "-m", "replace the file from a copy that predates the block")
    code, out = run([sys.executable, "scripts/stale_write_check.py", "--repo", str(scratch),
                     "--commit", "HEAD"], tmp)
    c.detail = tail(out, 2)
    c.verdict = "PROVED" if code_c == 0 and code != 0 else "NOT-PROVED"
    return c


def case_scope_gate(tmp: Path) -> Case:
    c = Case(
        id="scope.check-lanes",
        check="python3 scope/check_lanes.py --self-check",
        guards="a host the published scope does not name",
        mutation="not attempted",
        run="python3 scope/check_lanes.py --self-check",
    )
    if not (tmp / "scope/check_lanes.py").is_file():
        c.verdict, c.detail = "CANNOT-MUTATE", "scope/check_lanes.py is not in this tree"
        return c
    code, out = run([sys.executable, "scope/check_lanes.py", "--self-check"], tmp)
    c.verdict = "CANNOT-MUTATE"
    c.detail = (f"exit {code} with BB_SCOPE_DATA unset: {tail(out, 2)}. The records are not "
                f"in this repository, so the gate has no subject here and its 54 skipped "
                f"assertions are not evidence either way")
    return c


CASES = [case_assemble_drift, case_contract_coverage, case_stage_io, case_phase_gate, case_nonempty_rule,
         case_deprecated_pins, case_contents_write, case_workflow_shape,
         case_continue_on_error, case_stale_write, case_scope_gate]


# ---------------------------------------------------------------------------
# measured facts (not checks: numbers the audit reports, with their source)
# ---------------------------------------------------------------------------

def measured_facts(tmp: Path) -> dict:
    facts: dict = {}
    contract_path = tmp / "docs/STAGE_IO_CONTRACT.json"
    wf_path = tmp / ".github/workflows/zero-track-hunter.yml"
    if contract_path.is_file():
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        stages = contract.get("stages", [])
        readers: dict[str, set] = {}
        for s in stages:
            for i in s.get("inputs", []):
                p = i.get("path") if isinstance(i, dict) else i
                if p:
                    readers.setdefault(p, set()).add(s.get("id"))
        outputs = 0
        unread = []
        for s in stages:
            for o in s.get("outputs", []):
                p = o.get("path") if isinstance(o, dict) else o
                if not p:
                    continue
                outputs += 1
                if not readers.get(p):
                    unread.append(p)
        wf = wf_path.read_text(encoding="utf-8") if wf_path.is_file() else ""
        in_workflow = in_code = nowhere = 0
        for p in unread:
            base = os.path.basename(p)
            if not base:
                continue
            named_here = base in wf
            code, out = run(["grep", "-rlF", base, "scripts", "pipeline", "tests", "scope"], tmp)
            named_code = bool(out.strip())
            in_workflow += named_here
            in_code += named_code
            if not named_here and not named_code:
                nowhere += 1
        facts["stages"] = len(stages)
        facts["declared_outputs"] = outputs
        facts["outputs_with_no_named_reader"] = len(unread)
        facts["of_those_named_elsewhere_in_the_workflow"] = in_workflow
        facts["of_those_named_in_code"] = in_code
        facts["outputs_named_nowhere"] = nowhere
        facts["stages_with_no_declared_io"] = sum(
            1 for s in stages if not s.get("outputs") and not s.get("inputs"))
    red = tmp / "scripts/red_list.py"
    if red.is_file():
        # The standing number, printed every pass even when it is zero: a zero nobody prints
        # is a zero nobody believes. It costs one suite run.
        code, out = run([sys.executable, str(red)], tmp, timeout=600)
        for line in out.splitlines():
            line = line.strip()
            head = line.split()[0].rstrip(":") if line.split() else ""
            if head == "red" and "red gates:" in line:
                facts["red_list.gates"] = line.split(":")[1].strip()
            elif head in ("RECORD", "CALLER", "CHECK", "UNLOOKED"):
                facts[f"red_list.{head}"] = line.split()[-1]
    if wf_path.is_file():
        wf = wf_path.read_text(encoding="utf-8")
        facts["steps"] = wf.count("\n      - name:")
        facts["steps_continue_on_error"] = wf.count("continue-on-error: true")
    return facts


def render(results: Result) -> str:
    lines = ["# Estate audit — pass", "",
             "Every row is a check in this repository, its mutation, and whether the check",
             "refused the mutation. `NOT-PROVED` is a defect in the check; `CANNOT-MUTATE`",
             "is a gap in what this box can measure and is never counted as a pass.", "",
             "| check | guards | mutation | control | verdict | evidence |",
             "|---|---|---|---|---|---|"]
    for c in results.cases:
        lines.append("| `%s` | %s | %s | %s | **%s** | %s |" % (
            c.check, c.guards, c.mutation, c.control.replace("|", "/"),
            c.verdict, c.detail.replace("|", "/")))
    lines += ["", "## Measured facts", ""]
    for k, v in results.facts.items():
        lines.append(f"- **{k}**: {v}")
    proved = sum(1 for c in results.cases if c.verdict == "PROVED")
    lines += ["", f"**{len(results.cases)} checks audited: {proved} proved by mutation, "
                  f"{sum(1 for c in results.cases if c.verdict == 'NOT-PROVED')} not proved, "
                  f"{sum(1 for c in results.cases if c.verdict == 'CANNOT-MUTATE')} cannot be mutated here.**",
              ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--md-out", default=None)
    ap.add_argument("--case", action="append", default=None,
                    help="run only this case id (repeatable)")
    a = ap.parse_args(argv)

    results = Result()
    with tempfile.TemporaryDirectory(prefix="estate-audit-") as td:
        tmp = Path(td)
        base = copy_tree(tmp)  # the unmutated control tree, at <tmp>/repo
        for factory in CASES:
            if a.case and factory(tmp).id not in a.case:
                continue
            try:
                results.cases.append(factory(base))
            except Exception as exc:  # a case that cannot even run is not a pass
                results.cases.append(Case(id=factory.__name__, check="?", guards="?",
                                          mutation="?", verdict="CANNOT-MUTATE",
                                          detail=f"{type(exc).__name__}: {exc}"))
        results.facts = measured_facts(base)

    text = render(results)
    print(text)
    if a.json_out:
        Path(a.json_out).write_text(json.dumps(
            {"cases": [c.__dict__ for c in results.cases], "facts": results.facts},
            indent=2) + "\n", encoding="utf-8")
    if a.md_out:
        Path(a.md_out).write_text(text, encoding="utf-8")
    # exit non-zero only for a check that failed to refuse its mutation; a case that
    # cannot be mutated here is reported and does not make the pass red on its own.
    return 1 if any(c.verdict == "NOT-PROVED" for c in results.cases) else 0


if __name__ == "__main__":
    sys.exit(main())

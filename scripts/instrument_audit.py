#!/usr/bin/env python3
"""Count the harness's own checks, and what each one can say when it cannot see.

The question this answers is not "do the checks pass". It is "which checks have
ever been made to refuse something, and which of them can tell 'nothing found'
from 'nothing looked at'".

    python3 scripts/instrument_audit.py            # table + summary
    python3 scripts/instrument_audit.py --json     # the same, machine-readable

Population: every `scripts/*.py` or `scripts/*.sh` that a workflow in
`.github/workflows/` invokes. That is the set the harness actually runs, taken
from the runner's own definition rather than from a list someone maintained.

A check is a member of that set whose source contains a refusal path - an exit
code, a raised error, or a verdict word other than ok/pass - because a script
that cannot refuse is a producer, not a check.

Classes, per check:
  planted   a test or self-test names it AND asserts a refusal (a non-zero exit,
            an exception, or a refusal word). A test that only asserts the happy
            path does not count: it stays green when the check is deleted.
  not_measured  the source can say it could not see its subject ("not measured",
            "unmeasured", "absent", "unseen", "no subject"). Without this a check
            can only answer yes or no, so a missing input reads as a clean one.
  off       known to have been switched off, from the register below.

This is a count, not a proof. The proof for a registered check is a mutation:
disable the check, and its planted case must go red. `--mutate <name>` does that
for one registered check.

Two rules a case has to satisfy before it counts, both learned the hard way:

  * A case green on both sides is decoration. It must be red with the check off.
  * A case must be built in an environment where the thing it forbids is actually
    absent. A planted "no checkout beside this one" case built in a tempdir under
    /tmp passed for the wrong reason on a machine that had a checkout in /tmp: it
    was not testing the absence it claimed to test. Build the box, do not borrow
    the machine.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
TESTS = ROOT / "tests"

REFUSAL_WORDS = ("refus", "reject", "must not", "not a pass", "no subject", "unmeasured")
NOT_MEASURED_MARKERS = (
    "not measured",
    "not-measured",
    "unmeasured",
    "not_measured",
    "unseen",
    "no subject",
    "absent",
)

# Checks this lane has proved off, with the date and where the proof lives. The
# register is the only part of this file written by hand; everything else is read
# from the repo, so a check added tomorrow appears in the count without an edit.
OFF = {
    "build_quality_gate.py": "2026-12-16: PASS over an empty results tree",
    "build_funnel_gate.py": "2026-12-16: absent file counted as 0, printed 'none found'",
    "phase_gate.py": "2026-12-16: health check off when the report was missing",
    "export_agent_handoff.py": "2026-12-15: read the evidence sentence as a path",
    "run_triage_prioritization.py": "2026-12-15: dropped host and artefact path",
}

# Checks that were found off by another lane and are not re-proved here. Named so
# nothing is unaccounted for: a check in OFF must be either in MUTATIONS (this lane
# proves it goes red) or here with where its proof lives.
OFF_PROVED_ELSEWHERE = {
    "export_agent_handoff.py": "docs/HARNESS-DEFECTS-2026-12-15.md (leads lane)",
    "run_triage_prioritization.py": "docs/HARNESS-DEFECTS-2026-12-15.md (leads lane)",
}

VERDICT_PAT = re.compile(
    r"(sys\.exit\(\s*[1-9]|return\s+[1-9]\b|raise\s+\w*(Error|Exception)|exit\s+[1-9]\b)"
)


def invoked_scripts() -> dict[str, set[str]]:
    """script name -> the workflows that call it."""
    out: dict[str, set[str]] = {}
    if not WORKFLOWS.is_dir():
        return out
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        text = wf.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"scripts/([A-Za-z0-9_.-]+\.(?:py|sh))", text):
            out.setdefault(m.group(1), set()).add(wf.name)
    # A workflow that calls a shell wrapper calls whatever the wrapper calls. Without
    # this pass the population misses every python check behind a run_*.sh, which is
    # most of the gates.
    # Iterate to a fixed point: a wrapper called by a wrapper is still an invocation.
    # One pass missed every gate behind run_rrp_triage_bundle.sh, which is called by
    # pipeline_health_report.sh, which is called by a step.
    changed = True
    while changed:
        changed = False
        for wrapper in sorted((ROOT / "scripts").glob("*.sh")):
            if wrapper.name not in out:
                continue
            text = "\n".join(
                ln.split("#", 1)[0]
                for ln in wrapper.read_text(encoding="utf-8", errors="replace").splitlines()
            )
            # A wrapper calls a sibling by bare name (`run_if run_funnel_gate.sh`), so the
            # `scripts/` prefix cannot be required here.
            for m in re.finditer(r"([A-Za-z0-9_.-]+\.(?:py|sh))", text):
                name = m.group(1)
                if not (ROOT / "scripts" / name).is_file():
                    continue
                if name not in out:
                    out[name] = set(out[wrapper.name])
                    changed = True
                elif name in out and not out[wrapper.name] <= out[name]:
                    out[name] |= out[wrapper.name]
                    changed = True
    return out


def test_corpus() -> dict[str, str]:
    """file name -> its text, for the whole test tree."""
    corpus = {}
    if TESTS.is_dir():
        for p in TESTS.rglob("*.py"):
            corpus[str(p.relative_to(ROOT))] = p.read_text(encoding="utf-8", errors="replace")
    return corpus


def classify(script: str, corpus: dict[str, str]) -> dict:
    src_path = ROOT / "scripts" / script
    src = src_path.read_text(encoding="utf-8", errors="replace") if src_path.is_file() else ""
    stem = Path(script).stem
    mentions = {name: text for name, text in corpus.items() if stem in text}
    planted = sorted(
        name for name, text in mentions.items()
        if any(w in text.lower() for w in REFUSAL_WORDS)
    )
    not_measured = [m for m in NOT_MEASURED_MARKERS if m in src.lower()]
    return {
        "script": script,
        "is_check": bool(VERDICT_PAT.search(src)),
        "mentions": sorted(mentions),
        "planted": planted,
        "not_measured_vocabulary": sorted(set(not_measured)),
        "off": OFF.get(script, ""),
    }



# A planted case proves nothing until it goes red when the check is off. Each entry
# is a check, the smallest edit that switches it off, and the case that must notice.
# "A case green on both sides is decoration" is the rule this table enforces.
MUTATIONS = {
    "build_quality_gate.py": {
        "file": "scripts/build_quality_gate.py",
        "old": 'verdict = "UNMEASURED"',
        "new": 'verdict = "PASS"',
        "test": "tests/test_instrument_proofs.py::test_quality_gate_refuses_to_pass_over_an_empty_tree",
    },
    "build_funnel_gate.py": {
        "file": "scripts/build_funnel_gate.py",
        "old": 'return "not measured - file absent"',
        "new": "return zero_word",
        "test": "tests/test_instrument_proofs.py::test_funnel_gate_says_not_measured_for_an_absent_input",
    },
    "assert_positive_control.py": {
        "file": "scripts/assert_positive_control.py",
        "old": "    if stored != EXPECTED:",
        "new": "    if False:",
        "test": "tests/test_positive_control_instrument.py::test_the_control_refuses_when_the_wrong_fields_are_stored",
    },
    "phase_gate.py": {
        "file": "scripts/phase_gate.py",
        "old": '        return [\n            "meta/pipeline_health.md was never written',
        "new": '        return []\n        return [\n            "meta/pipeline_health.md was never written',
        "test": "tests/test_instrument_proofs.py::test_phase_gate_fails_when_the_health_report_never_appeared",
    },
}


def _pytest(node: str) -> int:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", node, "-q", "-p", "no:cacheprovider"],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    return proc.returncode


def mutate(name: str) -> int:
    """Switch one check off, and require its planted case to go red."""
    spec = MUTATIONS.get(name)
    if not spec:
        print(f"no mutation registered for {name}")
        return 2
    path = ROOT / spec["file"]
    original = path.read_text(encoding="utf-8")
    if spec["old"] not in original:
        print(f"{name}: mutation does not apply - the code it targets has moved")
        return 2
    baseline = _pytest(spec["test"])
    if baseline != 0:
        print(f"{name}: BASELINE RED - the case fails before the check is switched off")
        return 1
    try:
        path.write_text(original.replace(spec["old"], spec["new"], 1), encoding="utf-8")
        mutant = _pytest(spec["test"])
    finally:
        path.write_text(original, encoding="utf-8")
    if mutant == 0:
        print(f"{name}: DECORATION - the case stays green with the check switched off")
        return 1
    print(f"{name}: PROVED - case green on the check, red with it off")
    return 0


def mutate_all() -> int:
    rc = 0
    for name in MUTATIONS:
        rc |= mutate(name)
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--mutate", help="switch one registered check off and require its case to go red")
    ap.add_argument("--mutate-all", action="store_true", help="do that for every registered check")
    a = ap.parse_args(argv)

    if a.mutate_all:
        return mutate_all()
    if a.mutate:
        return mutate(a.mutate)

    scripts = invoked_scripts()
    corpus = test_corpus()
    rows = [classify(s, corpus) for s in sorted(scripts)]
    checks = [r for r in rows if r["is_check"]]
    # A gate that writes a verdict and cannot refuse is a gate nothing stops on.
    # build_quality_gate and build_funnel_gate both `raise SystemExit(main())` with
    # main() returning 0 on every path, so their verdicts are read by a human and by
    # whatever greps them, never by the run.
    verdict_only = []
    for r in rows:
        if r["is_check"]:
            continue
        sp = ROOT / "scripts" / r["script"]
        if not sp.is_file():
            continue
        src = sp.read_text(encoding="utf-8", errors="replace")
        if re.search(r"verdict|BLOCKED|STARVED|FAIL", src):
            verdict_only.append(r["script"])

    no_planted = [r["script"] for r in checks if not r["planted"]]
    unmentioned = [r["script"] for r in checks if not r["mentions"]]
    no_not_measured = [r["script"] for r in checks if not r["not_measured_vocabulary"]]
    off = [r["script"] for r in checks if r["off"]]
    proven = [r["script"] for r in checks if r["planted"] and r["not_measured_vocabulary"]]

    summary = {
        "method": "workflow-invoked scripts with a refusal path in their source",
        "invoked_scripts": len(rows),
        "checks": len(checks),
        "checks_without_planted_case": len(no_planted),
        "checks_that_cannot_say_not_measured": len(no_not_measured),
        "checks_off": len(off),
        "checks_planted_and_not_measured": len(proven),
        "no_planted_case": no_planted,
        "no_test_mentions_it": unmentioned,
        "verdict_but_cannot_refuse": verdict_only,
        "cannot_say_not_measured": no_not_measured,
        "off": {k: OFF[k] for k in off},
    }
    if a.json:
        print(json.dumps({"summary": summary, "checks": checks}, indent=2))
        return 0

    print(f"invoked scripts: {summary['invoked_scripts']}")
    print(f"of those, checks (have a refusal path): {summary['checks']}")
    print(f"  no planted case:                  {summary['checks_without_planted_case']}")
    print(f"    of which no test mentions it:    {len(summary['no_test_mentions_it'])}")
    print(f"  cannot say not-measured:          {summary['checks_that_cannot_say_not_measured']}")
    print(f"  found off:                        {summary['checks_off']}")
    print(f"  planted AND not-measured:         {summary['checks_planted_and_not_measured']}")
    print("")
    print(f"  verdict but cannot refuse:        {len(verdict_only)}")
    print("")
    print("verdict but cannot refuse:")
    for v in verdict_only:
        print(f"  {v}")
    print("")
    print("no planted case:")
    for s in no_planted:
        print(f"  {s}")
    print("")
    print("found off:")
    for s, why in summary["off"].items():
        print(f"  {s} - {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

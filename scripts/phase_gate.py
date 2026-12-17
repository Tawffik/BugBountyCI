#!/usr/bin/env python3
"""Phase Failure Gate.

Fails the run when a stage did not measure what the run reports. Four checks,
each one a fact the pipeline can verify about itself:

  1. every step's own outcome (from the GitHub steps context) is success, or is
     on the advisory allowlist. A step that is `continue-on-error: true` still
     reports its raw `outcome`, so this sees failures the green tick hides.
  2. `logs/phase_failures.txt` exists. A run whose failure log never appeared
     cannot claim "every core tool invocation exited 0".
  3. every critical phase wrote its status file, and none says ERROR/PARTIAL.
  4. the pipeline health verdict is not BROKEN.
  5. every stage's DECLARED outputs are on disk at the end of the run, and no
     stage reads a file that no earlier stage writes. This is the general form of
     the `urls/all.txt` defect on run 49539146847: the file was declared, it had
     661 URLs at collection (the stage's own phase record says `urls=661`), and it
     was 0 bytes when the report read it. Nothing compared the declaration with
     the disk. scripts/stage_io.py does, against docs/STAGE_IO_CONTRACT.json.

Exit 0 only when all five hold. Exit 1 prints one `::error::` per reason.

  python3 scripts/phase_gate.py --results-dir results/123-4 \
      --steps /tmp/steps.json --allowlist .github/phase_gate_allowlist.txt
"""
from __future__ import annotations

import argparse
import os
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_outcome

# a step that is allowed to fail without making the run untrustworthy
DEFAULT_ADVISORY = {
    "s_check_for_newer_tool_versions",
    "s_discord_notification",
    "s_save_snapshot_cache",
}

PHASE_BAD_MARKERS = (
    "not_applicable with no precondition",
    "phase file absent",
    "phase=not_configured",
    "phase=blocked_by_environment",
    "phase=ERROR",
    "phase=PARTIAL",
    "phase file malformed",
    "phase file unexpected type",
)


def load_allowlist(path: str | None) -> set[str]:
    allow = set(DEFAULT_ADVISORY)
    if not path:
        return allow
    p = Path(path)
    if not p.exists():
        return allow
    for line in p.read_text(errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            allow.add(line)
    return allow


def step_states(steps_path: str | None, allow: set[str]) -> list[tuple[str, str]]:
    """Every step's state as (state, sentence), using the shared vocabulary in run_outcome.

    A step the run never reached is `never_ran` and is not a failure: on run 50032674405 the cancel landed at step 21
    of 92 and the gate called the other 71 steps failures, so a cancelled run read as a broken one.
    """
    if not steps_path:
        return [(run_outcome.FAILURE, "no steps context was supplied - the gate cannot see step outcomes")]
    p = Path(steps_path)
    if not p.exists():
        return [(run_outcome.FAILURE, f"steps context {steps_path} does not exist")]
    try:
        data = json.loads(p.read_text() or "{}")
    except (OSError, ValueError) as exc:
        return [(run_outcome.FAILURE, f"steps context unreadable: {exc}")]
    if not isinstance(data, dict):
        return [(run_outcome.FAILURE, "steps context is not an object")]
    run = run_outcome.run_state(data)
    out = []
    # A step skipped after the run stopped is `never_ran`, not a pass. Until this flag existed, a run that failed at
    # step 7 of 92 reported the 68 steps behind it as clean - the same confusion the cancel case was fixed for, one
    # state over. A step skipped by its own condition *before* anything stopped is not applicable and stays quiet:
    # the estate switches whole stages off on purpose, and calling those never_ran would put sixty lines on every
    # green run.
    stopped = run == run_outcome.CANCELLED
    for sid, st in data.items():
        if not isinstance(st, dict):
            continue
        outcome = str(st.get("outcome") or st.get("conclusion") or "").lower()
        ran_and_failed = outcome not in ("success", "skipped", "neutral", "", "cancelled")
        if sid in allow:
            # Advisory, so it is not reported - but the runner still skipped what came after it.
            if ran_and_failed or outcome == "cancelled":
                stopped = True
            continue
        if outcome == "success":
            continue
        if ran_and_failed:
            # A step killed at timeout-minutes arrives here as outcome=failure,
            # not cancelled: proved on run 49166801434, where a step under a 60s
            # ceiling was killed and the steps context said outcome=failure. The
            # gate cannot see why a step failed, so it names the step and leaves
            # the cause to that step's log.
            stopped = True
            out.append((run_outcome.FAILURE,
                        f"step {sid} outcome=failure - the step did not finish, so do not read its stage as clean"))
            continue
        if outcome == "cancelled" or stopped:
            out.append((run_outcome.NEVER_RAN, f"step {sid} was never reached - the run stopped before it, so do "
                                               f"not read the stage as clean or as broken"))
    return out


def step_errors(steps_path: str | None, allow: set[str]) -> list[str]:
    """Only the steps that ran and did not finish clean. `never_ran` is not a failure."""
    return [msg for state, msg in step_states(steps_path, allow) if state == run_outcome.FAILURE]


def failure_log_errors(rd: Path) -> list[str]:
    f = rd / "logs" / "phase_failures.txt"
    if not f.exists():
        return ["logs/phase_failures.txt was never created - the failure log itself "
                "did not report, which is not the same fact as no failures"]
    body = f.read_text(errors="replace").strip()
    if not body:
        return []
    return [f"phase failure: {line}" for line in body.splitlines() if line.strip()]


def phase_integrity_errors(rd: Path, run_cancelled: bool = False) -> list[str]:
    try:
        from collect_phase_integrity_flags import collect_phase_integrity_flags
    except Exception as exc:  # pragma: no cover - import is local to the repo
        return [f"phase integrity check unavailable: {exc}"]
    errors = []
    for flag in collect_phase_integrity_flags(str(rd), run_cancelled=run_cancelled):
        if any(marker in flag for marker in PHASE_BAD_MARKERS):
            errors.append(f"critical phase: {flag.lstrip('- ')}")
    return errors


def input_refusals(rd: Path) -> tuple[list[str], list[str]]:
    """(failures, no_input) from the steps that recorded what they had to work on.

    `no_input` is a fact about the target, not a broken run: the step recorded the empty input and carried on, and the
    run's verdict becomes no_input. `failure` is the producer saying it produced rows and the file not having them.
    """
    failures, empty = [], []
    d = rd / "meta" / "refusals"
    if not d.is_dir():
        return failures, empty
    for f in sorted(d.glob("*.json")):
        try:
            rec = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            failures.append(f"input record {f.name} is unreadable - a step's receipt that cannot be read is a defect")
            continue
        reason = rec.get("reason") or f"{rec.get('path')}, {rec.get('rows')} row(s)"
        if str(rec.get("outcome")) == "failure":
            failures.append(f"{rec.get('step')}: {reason} - the producing stage said it produced rows")
        elif str(rec.get("outcome")) == "no_input":
            empty.append(f"{rec.get('step')}: {reason}")
    return failures, empty


def health_errors(rd: Path) -> list[str]:
    report = rd / "meta" / "pipeline_health.md"
    if not report.exists():
        # Check 4 asks whether the health verdict is BROKEN. A report that never
        # appeared answers nothing, and until 2026-12-16 it answered "not BROKEN"
        # by returning an empty list: the check was off exactly when its subject
        # was missing, which is the one case it exists to catch.
        return [
            "meta/pipeline_health.md was never written - check 4 (health not BROKEN) "
            "had no subject, so this run cannot claim its health is clean"
        ]
    for line in report.read_text(errors="replace").splitlines():
        if line.startswith("## Overall:") and "BROKEN" in line:
            return [f"pipeline health verdict: {line.split('## Overall:', 1)[1].strip()}"]
    return []


def bounded_call_report(rd: Path) -> tuple[list[str], str]:
    """How many bounded tool calls ran, and how many were killed at their cap.

    Returns (warnings, summary_line). An ABORTED call is not an error here - a stage
    is allowed to tolerate a tool that hangs - but it must never be invisible: a green
    run with four killed tools reads as a clean sweep unless the number is printed.
    A missing logs/timeouts.tsv is reported too, because a run with bounded calls and
    no record of them is a run whose aborts nobody can count.
    """
    f = rd / "logs" / "timeouts.tsv"
    if not f.exists():
        return ([], "bounded tool calls: no record (logs/timeouts.tsv missing)")
    rows = [line.split("\t") for line in f.read_text(errors="replace").splitlines() if line.strip()]
    aborted = [r for r in rows if len(r) >= 5 and r[4] == "ABORTED"]
    failed = [r for r in rows if len(r) >= 5 and r[4] == "FAILED"]
    line = (f"bounded tool calls: {len(rows)} recorded, {len(aborted)} ABORTED at timeout, "
            f"{len(failed)} FAILED, {len(rows) - len(aborted) - len(failed)} OK")
    warnings = []
    for r in aborted:
        phase, secs = (r[0], r[1]) if len(r) > 1 else ("unknown", "?")
        cmd = r[5] if len(r) > 5 else ""
        warnings.append(f"ABORTED at timeout: {phase} killed after {secs}s - {cmd.strip()[:80]}")
    return warnings, line


def cut_short_report(rd: Path) -> list[str]:
    """Phases whose stage was stopped at its budget, with the fraction it covered.

    A truncation is neither a pass nor a failure - the stage did work and says how much of it - so this
    is a warning, not an error. What it must never be is silent: on run 50057082301 the only possible end
    to a slow dalfox was a kill at the step ceiling, which would have read as a broken run rather than as
    a scanner that covered part of a feed.
    """
    warnings = []
    phases = rd / "meta" / "phases"
    if not phases.is_dir():
        return warnings
    for pj in sorted(phases.glob("*.json")):
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        cuts = data.get("cut_short") or {}
        if isinstance(cuts, dict):
            items = [(k, v) for k, v in cuts.items() if v]
        elif isinstance(cuts, list):
            items = [(pj.stem, str(v)) for v in cuts if v]
        else:
            items = []
        for tool, sentence in items:
            warnings.append(f"cut short: {pj.stem}/{tool} - {sentence}")
    return warnings


def stage_io_errors(rd: Path, contract: str | None) -> list[str]:
    """Check 5: what each stage declares against what is on disk.

    A missing contract is itself a failure: without it the declared IO of every
    stage is unchecked, and "unchecked" has to be louder than "checked and clean".
    """
    if not contract:
        # Opt-in on purpose. A caller that does not pass a contract (a fault-injection
        # replay, a script that only wants the phase checks) is not failed for it; the
        # workflow always passes one, so a run always has check 5. A contract that is
        # named but missing IS a failure: that is a broken wiring, not a choice.
        return []
    cpath = Path(contract)
    if not cpath.exists():
        return [f"stage_io: contract {contract} does not exist - no stage's declared outputs "
                f"were compared with the disk"]
    try:
        data = json.loads(cpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"stage_io: contract {contract} is unreadable ({exc})"]
    try:
        from stage_io import check_stage_io
    except Exception as exc:  # pragma: no cover - import is local to the repo
        return [f"stage_io: checker unavailable ({exc})"]
    # Handoff edges are fatal only when asked for. They stay opt-in until the contract
    # has no unattributed reads left, because a gate that is red on its own blind spots
    # is a gate people switch off - and that is how the all.txt defect survived.
    strict = str(os.environ.get("BB_STRICT_HANDOFFS", "")).strip().lower() in ("1", "true", "yes", "on")
    failures, _warnings, _summary = check_stage_io(rd, data, strict_handoffs=strict)
    return [f"stage_io: {f}" for f in failures]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail the run when a stage did not report.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--steps", help="JSON of the GitHub steps context (toJSON(steps))")
    ap.add_argument("--allowlist", help="one step id per line; failures are advisory")
    ap.add_argument("--stage-io-contract", default="docs/STAGE_IO_CONTRACT.json",
                    help="declared stage inputs/outputs to compare against the results tree "
                         "(the workflow passes docs/STAGE_IO_CONTRACT.json)")
    a = ap.parse_args(argv)

    rd = Path(a.results_dir)
    allow = load_allowlist(a.allowlist)
    # A cancelled run is not a run that failed its later stages. The steps context records the
    # cancellation, so the gate can tell "the stage failed" from "the run stopped before it" - the
    # third state that absence was being forced into.
    try:
        _steps = json.loads(Path(a.steps).read_text(encoding="utf-8")) if a.steps else {}
    except (OSError, ValueError):
        _steps = {}
    run = run_outcome.run_state(_steps)
    cancelled = run == run_outcome.CANCELLED
    states = step_states(a.steps, allow)
    never = [msg for state, msg in states if state == run_outcome.NEVER_RAN]
    input_failures, no_input = input_refusals(rd)
    errors = ([msg for state, msg in states if state == run_outcome.FAILURE]
              + failure_log_errors(rd)
              + phase_integrity_errors(rd, cancelled)
              + input_failures)
    subject_errors = []
    if not cancelled:
        # These two ask about subjects a cancelled run never produced: the health report is written by a later step,
        # and the stage IO comparison is about a run that got to the end. Asking them of a cancelled run is how its
        # never-reached steps turned into failures.
        subject_errors = health_errors(rd) + stage_io_errors(rd, a.stage_io_contract)
        if no_input:
            # The target produced nothing, so the declared outputs that are missing are explained by that and are not
            # the run's failure. They are still printed: a run with no input and a run with a real gap look the same
            # in the stage IO list, and the reader gets both.
            print(f"::warning::{len(subject_errors)} subject check(s) not counted against this run: the run recorded "
                  f"no_input, so a missing declared output is explained by an empty target")
        else:
            errors += subject_errors

    warnings, bounded_line = bounded_call_report(rd)
    # A stage stopped at its budget declared the truncation. It is printed with the other warnings and it
    # does not change the verdict: the run is not broken by a scanner that ran out of the time it was given.
    cut_short = cut_short_report(rd)
    warnings = cut_short + warnings
    print(bounded_line)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write("### " + bounded_line + "\n")
                for w in warnings:
                    fh.write("- " + w + "\n")
        except OSError:
            pass
    for w in warnings:
        print("::warning::" + w)

    verdict = (run_outcome.CANCELLED if cancelled
               else run_outcome.FAILURE if errors
               else run_outcome.NO_INPUT if no_input
               else run_outcome.PASS)
    record = {"verdict": verdict, "run_state": run, "never_reached": never, "observed_failures": errors,
              "no_input": no_input, "cut_short": cut_short,
              "steps_cancelled": sum(1 for st in (_steps or {}).values()
                                     if isinstance(st, dict)
                                     and str(st.get("outcome") or st.get("conclusion") or "").lower() == "cancelled")}
    try:
        (rd / "meta").mkdir(parents=True, exist_ok=True)
        (rd / "meta" / "run_outcome.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                                      encoding="utf-8")
    except OSError as exc:
        print(f"::warning::could not write meta/run_outcome.json: {exc}")

    if verdict == run_outcome.CANCELLED:
        # A cancelled run reports cancelled. It names what it never reached, and it still shows what was observed
        # before the stop - but the verdict is not failure, because the run did not fail; it stopped.
        print(f"::notice::this run was cancelled, so its verdict is cancelled and not failure. "
              f"{len(never)} step(s) were never reached and {len(errors)} failure(s) were observed before the stop.")
        for msg in never:
            print("::notice::" + msg)
        for err in errors:
            print("::warning::observed before the cancel: " + err)
        print(f"phase failure gate: verdict=cancelled never_reached={len(never)} "
              f"observed_failures={len(errors)} record=meta/run_outcome.json")
        return 0
    if verdict == run_outcome.NO_INPUT:
        # The run finished and some step had nothing to work on. That is a fact about the target, and it is its own
        # verdict: not a pass (which would say the pipeline did its work) and not a failure (which would say it broke).
        print(f"::notice::verdict=no_input: this run finished, and {len(no_input)} step(s) had nothing to work on - "
              f"that is a fact about the target, not a broken run.")
        for line in no_input:
            print("::notice::no_input: " + line)
        print(f"phase failure gate: verdict=no_input empty_inputs={len(no_input)} record=meta/run_outcome.json")
        return 0
    if verdict == run_outcome.PASS:
        print("phase failure gate: every step outcome clean, every critical phase "
              "reported, health not BROKEN, every declared stage output on disk")
        print("phase failure gate: verdict=pass record=meta/run_outcome.json")
        return 0
    print("::error::this run did not measure what it reports:")
    for err in errors:
        print(f"::error::{err}")
    if never:
        # One line, not one per step: a run that stopped at step 7 leaves 68 of them, and the reader needs the shape
        # (where it stopped and how much is behind that) rather than the list.
        first = never[0].split()[1] if len(never[0].split()) > 1 else never[0]
        print(f"::notice::{len(never)} step(s) were never reached, from {first} onward - the run stopped before them, "
              f"so they are neither passes nor failures")
    print(f"phase failure gate: verdict=failure {len(errors)} reason(s) never_reached={len(never)} - see above")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

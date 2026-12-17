#!/usr/bin/env python3
"""require_input - a step says what it read, and what it means when there was nothing.

On run 50032674405 the cancel landed at step 21 of 92 and six steps that carry `if: always()` reported `done` on inputs
that never existed - including an export of an agent handoff for a run that probed none of its 144 subdomains. A step
that says done without saying what it did it to is the shape that produces an artefact which looks like work.

Each step calls this with its own id. The table below is the only place that knows what each step reads:

  required   the step's output is meaningless without this input.
  observe    the step has a subject but an empty one is a legitimate outcome; the count is printed and recorded.

And an empty input has two meanings, which is the whole point of this file:

  no_input   nothing was produced for this step to work on. A fact about the target, not a broken run: the refusal is
             recorded with the path and the row count, the step carries on, and the run's verdict becomes `no_input`.
             Five red steps for "the target had nothing" teaches everyone to read red as noise.
  failure    the stage that produces this input said it produced rows and the file does not have them. That is a
             defect in this run and the step fails. Red stays reserved for it.

WHERE THE PRODUCER'S WORD COMES FROM, and when `failure` is reachable at all: `input_guard.producer_count()` - the
stage registry this file now imports instead of keeping its own idea of what a stage read. It reads the run's
`meta/stage_inputs.jsonl` ledger and any phase record whose detail carries `key=N` for the path. So `failure` is live
exactly where a producer recorded a count, and an empty input that no producer ever counted is `no_input`. That means
a run's `no_input` is NOT proof the producer was fine - it says nobody spoke for that file. The steps whose subject is
the whole results tree (redact, prune, preflight, upload) have no single producer to ask, so for them `failure` is
unreachable by design and the tree's emptiness is the sum of the other records.

    python3 scripts/require_input.py --results-dir results/123-4 --spec s_export_agent_handoff

Exit: 0 the input is there (or the spec only observes), 1 the producer said rows and the file has none, 3 nothing to
work on (recorded as no_input; the calling step must treat 3 as non-fatal), 2 usage or unknown spec.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Iterable, List, NamedTuple, Optional, Tuple

try:  # the stage facts live in one place, and this is that place
    import input_guard
except Exception:  # noqa: BLE001 - a missing sibling must not stop a step from saying what it read
    input_guard = None

REQUIRED = "required"
OBSERVE = "observe"

OK = "ok"
NO_INPUT = "no_input"
FAILURE = "failure"

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_NO_INPUT = 3


class Spec(NamedTuple):
    step: str
    kind: str
    inputs: Tuple[Tuple[str, int], ...]      # (path relative to the results dir, minimum rows)
    note: str = ""
    # (phase record, count key) of the stage that was supposed to produce this input. When the producer says it
    # produced rows and the file does not have them, that is a real defect and the step fails. When the producer says
    # nothing or says zero, an empty input is `no_input`.
    expect_from: Optional[Tuple[str, str]] = None


# "." means the results tree itself: the count is files on disk, for the steps whose subject is the whole artifact.
SPECS: Tuple[Spec, ...] = (
    Spec("s_information_disclosure_out_of_scope", OBSERVE, (),
         "no file input: the step records a switch that was off"),
    Spec("s_data_fence_pre_ai", OBSERVE, (("urls/all.txt", 1),),
         "the gate has its own refusal; this prints the surface it is judging"),
    Spec("count_findings", OBSERVE, (("nuclei/findings.jsonl", 1),)),
    Spec("s_save_snapshot_cache", OBSERVE, (), "no file input: the step caches the artifact directory"),
    Spec("s_historical_404_url_pivot_offline_correla", REQUIRED, (("urls/all.txt", 1),)),
    Spec("s_historical_pivot_bounded_validation_hunt", REQUIRED, (("info_disclosure/historical_pivots.jsonl", 1),)),
    Spec("s_representation_differential_accept_html", REQUIRED, (("live/live.txt", 1),)),
    Spec("s_pipeline_health_report", OBSERVE, (), "no single input: it reads every phase record"),
    Spec("s_data_fence", OBSERVE, (("meta/fence-events.jsonl", 1),)),
    Spec("s_context_budget", OBSERVE, (("meta/fence-events.jsonl", 1),),
         "the budget script exits 3 (never_ran) when no model-carrying step ran, and 1 when one did and the door "
         "left no event"),
    Spec("triage", OBSERVE, (("nuclei/findings.jsonl", 1),)),
    Spec("s_professional_report_export", OBSERVE, (("ai/security_report.md", 1),)),
    Spec("s_redact_secret_shaped_values_before_artif", REQUIRED, ((".", 1),),
         "the whole tree: redacting nothing means there was nothing to redact"),
    Spec("s_prune_heavy_paths_before_artifact_upload", REQUIRED, ((".", 1),),
         "the whole tree: pruning nothing means there was no artifact to prune"),
    Spec("artifact_preflight", REQUIRED, ((".", 1),)),
    Spec("s_export_agent_handoff", REQUIRED, (("live/live.txt", 1),), "an empty live set is not a handoff"),
    Spec("s_refusal_record", OBSERVE, (), "no file input: it records a refusal that already happened"),
    Spec("s_upload_results_artifact", REQUIRED, ((".", 1),)),
    Spec("s_discord_notification", OBSERVE, (("subdomains/all_subs.txt", 1),)),
    Spec("s_phase_failure_gate", OBSERVE, (), "no file input: it judges the steps context"),
)

BY_STEP = {s.step: s for s in SPECS}


def count_rows(path: Path) -> Tuple[str, int]:
    """(state, rows) for one input: absent, empty, or rows."""
    if not path.exists():
        return "absent", 0
    if path.is_dir():
        rows = sum(1 for p in path.rglob("*") if p.is_file())
    else:
        try:
            rows = sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
        except OSError:
            return "absent", 0
    return ("empty" if rows == 0 else "rows"), rows


def expected_rows(results_dir: str, spec: Spec, rel: str = "") -> Optional[int]:
    """What the stage that was supposed to produce this input said it produced, if it said anything.

    An explicit `expect_from` on the spec wins. Otherwise the answer comes from `input_guard.producer_count`, which is
    the ledger plus the phase records - derived from the run, not guessed here.
    """
    if not spec.expect_from:
        if input_guard is None or not rel:
            return None
        try:
            found = input_guard.producer_count(Path(results_dir), rel)
        except Exception:  # noqa: BLE001 - a producer lookup that fails is "nobody spoke", not a crash
            return None
        return found[0] if found else None
    phase, key = spec.expect_from
    try:
        data = json.loads((Path(results_dir) / phase).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    node = data
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    try:
        return int(node)
    except (TypeError, ValueError):
        return None


def _recorded(rd: Path, label: str) -> bool:
    """Whether a producer recorded this path at all, whatever it recorded. Zero is a record; silence is not."""
    if input_guard is None or not label:
        return False
    rel = label
    try:
        for row in input_guard.read_ledger(rd):
            if row.get("kind") == "record" and row.get("path") == rel:
                return True
    except Exception:  # noqa: BLE001 - an unreadable ledger is "nobody said"
        return False
    return False


def _stopped_by(rd: Path) -> str:
    """The step that failed before this one ran, from the run's own ledger, or "".

    2026-12-17, runs 50052180422 and 50052612582: scope provisioning failed at step 6, and the run then printed
    `no_input: live/live.txt, 0 row(s) (absent) - nothing to do here, and that is a fact about the target`. The state
    was right and the sentence was false. A notice that cannot say which cause it had is not allowed to say the
    target had nothing.
    """
    if input_guard is None:
        return ""
    try:
        for row in input_guard.read_ledger(rd):
            if row.get("kind") == "result" and row.get("status") in ("not_run", "error"):
                return str(row.get("stage") or "")
    except Exception:  # noqa: BLE001 - an unreadable ledger is "nobody said", not a crash here
        return ""
    return ""


def check(results_dir: str, spec: Spec) -> Tuple[str, List[str], List[dict]]:
    """(outcome, receipt lines, records) for one step's inputs."""
    rd = Path(results_dir)
    lines, records = [], []
    outcome = OK
    for rel, minimum in spec.inputs:
        expected = expected_rows(results_dir, spec, rel)
        state, rows = count_rows(rd if rel == "." else rd / rel)
        label = "the results tree" if rel == "." else rel
        unit = "file(s)" if rel == "." else "row(s)"
        lines.append(f"{spec.step}: {label} {rows} {unit} ({state})")
        if state == "rows" and rows >= minimum:
            continue
        if spec.kind == OBSERVE:
            continue
        # Empty or absent. Whether that is a broken run or a fact about the target is the producer's word against the
        # file: rows promised and not there is a defect; nothing promised is no_input.
        this = FAILURE if (expected or 0) > 0 else NO_INPUT
        if outcome != FAILURE:
            outcome = this
        records.append({"step": spec.step, "path": label, "state": state, "rows": rows, "minimum": minimum,
                        "expected_rows": expected, "outcome": this,
                        "reason": f"no input: {label}, {rows} {unit}"
                                  + (" (absent)" if state == "absent" else "")
                                  + (f"; the producing stage said {expected}" if expected else "")})
    if not spec.inputs:
        lines.append(f"{spec.step}: no file input ({spec.note})")
    return outcome, lines, records


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Say what this step read, and what it means when there was nothing.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--spec", required=True)
    a = ap.parse_args(list(argv) if argv is not None else None)
    spec = BY_STEP.get(a.spec)
    if spec is None:
        print(f"require_input: no spec for step {a.spec!r}. Add it to SPECS in scripts/require_input.py - a step "
              f"with no entry is a step nobody has said what it reads.", file=sys.stderr)
        return EXIT_USAGE
    outcome, lines, records = check(a.results_dir, spec)
    rd = Path(a.results_dir)
    for line in lines:
        print(line)
    try:
        (rd / "logs").mkdir(parents=True, exist_ok=True)
        with open(rd / "logs" / "input-receipts.txt", "a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    except OSError:
        pass
    if spec.kind == OBSERVE or outcome == OK:
        return EXIT_OK
    if os.environ.get("BBCI_REFUSE_ON_EMPTY", "1").strip().lower() in ("0", "false", "no", "off"):
        outcome = OK          # a person asked this run to push through; the record still says what was empty
    for rec in records:
        rec["outcome"] = outcome
        try:
            (rd / "meta" / "refusals").mkdir(parents=True, exist_ok=True)
            (rd / "meta" / "refusals" / f"{spec.step}.json").write_text(
                json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except OSError:
            pass
        if outcome == FAILURE:
            print(f"::error::{rec['reason']} - the stage that produces it said it produced rows, so this is a defect",
                  file=sys.stderr)
        elif outcome == NO_INPUT:
            # Two absences, two sentences. A producer that ran and recorded zero is a fact about the target; a file
            # no producer ever counted says nothing about the target at all, and names the step that stopped it.
            # `expected_rows` is None for a producer that recorded 0 as well as for one that never spoke, because
            # `input_guard.producer_count` only counts a positive record as history ("a later stage reporting the
            # same path as 0 is the symptom, not the history"). So the branch is decided by whether a record row for
            # this path exists at all, which is the only thing that says the producer ran.
            recorded = _recorded(rd, rec.get("path") or "")
            if rec.get("expected_rows") is not None or recorded:
                cause = ("the stage that produces it ran and recorded %s, so the zero is a fact about the target"
                         % (rec.get("expected_rows") if rec.get("expected_rows") is not None else 0))
            else:
                stopped = _stopped_by(rd)
                cause = ("no producer ever counted it, so this says nothing about the target: the run never "
                         "collected it" + (f" - {stopped} failed before this step ran" if stopped else ""))
            print(f"::notice::no_input: {rec['reason']} - {cause}", file=sys.stderr)
    if outcome == FAILURE:
        return EXIT_FAILURE
    if outcome == NO_INPUT:
        return EXIT_NO_INPUT
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

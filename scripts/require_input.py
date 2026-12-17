#!/usr/bin/env python3
"""require_input - a step says what it read, and refuses when there was nothing to read.

On run 50032674405 the cancel landed at step 21 of 92 and six steps that carry `if: always()` reported `done` on inputs
that never existed - including an export of an agent handoff for a run that probed none of its 144 subdomains. A step
that says done without saying what it did it to is the shape that produces an artefact which looks like work.

Each step calls this with its own id. The table below is the only place that knows what each step reads:

  required   the step's output is meaningless without this input. Absent or empty is a REFUSAL: the step exits 1 with
             the reason, naming the path and the count it read, so the run records "no live hosts to export:
             live/live.txt, 0 rows" instead of shipping an empty handoff as a success.
  observe    the step has a subject but an empty one is a legitimate outcome. The count is printed and recorded and
             the step carries on - a step that runs with nothing to do should say so rather than stay quiet.

    python3 scripts/require_input.py --results-dir results/123-4 --spec s_export_agent_handoff

Exit: 0 the input is there (or the spec observes only), 1 refused, 2 usage or unknown spec.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Iterable, List, NamedTuple, Optional, Tuple

REQUIRED = "required"
OBSERVE = "observe"


class Spec(NamedTuple):
    step: str
    kind: str
    inputs: Tuple[Tuple[str, int], ...]      # (path relative to the results dir, minimum rows)
    note: str = ""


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
         "the budget script itself exits 1 when there are no call events"),
    Spec("triage", OBSERVE, (("nuclei/findings.jsonl", 1),)),
    Spec("s_professional_report_export", OBSERVE, (("ai/security_report.md", 1),)),
    Spec("s_redact_secret_shaped_values_before_artif", REQUIRED, ((".", 1),),
         "the whole tree: redacting nothing is a refusal, not a clean redaction"),
    Spec("s_prune_heavy_paths_before_artifact_upload", REQUIRED, ((".", 1),),
         "the whole tree: pruning nothing means there was no artifact to prune"),
    Spec("artifact_preflight", REQUIRED, ((".", 1),)),
    Spec("s_export_agent_handoff", REQUIRED, (("live/live.txt", 1),),
         "an empty live set is not a handoff"),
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


def check(results_dir: str, spec: Spec) -> Tuple[bool, List[str], List[dict]]:
    """(ok, receipt lines, refusal records) for one step's inputs."""
    rd = Path(results_dir)
    lines, records, ok = [], [], True
    for rel, minimum in spec.inputs:
        state, rows = count_rows(rd if rel == "." else rd / rel)
        label = "the results tree" if rel == "." else rel
        unit = "file(s)" if rel == "." else "row(s)"
        lines.append(f"{spec.step}: {label} {rows} {unit} ({state})")
        if state != "rows" or rows < minimum:
            ok = False
            records.append({"step": spec.step, "path": label, "state": state, "rows": rows,
                            "minimum": minimum,
                            "reason": f"{'no' if state == 'empty' else 'no'} input: {label}, {rows} {unit}"
                                      f"{' (absent)' if state == 'absent' else ''}"})
    if not spec.inputs:
        lines.append(f"{spec.step}: no file input ({spec.note})")
    return ok, lines, records


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Say what this step read, and refuse when there was nothing.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--spec", required=True)
    a = ap.parse_args(list(argv) if argv is not None else None)
    spec = BY_STEP.get(a.spec)
    if spec is None:
        print(f"require_input: no spec for step {a.spec!r}. Add it to SPECS in scripts/require_input.py - a step "
              f"with no entry is a step nobody has said what it reads.", file=sys.stderr)
        return 2
    ok, lines, records = check(a.results_dir, spec)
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
    refuse_enabled = os.environ.get("BBCI_REFUSE_ON_EMPTY", "1").strip().lower() not in ("0", "false", "no", "off")
    if spec.kind == OBSERVE or not refuse_enabled:
        return 0
    if ok:
        return 0
    for rec in records:
        try:
            (rd / "meta" / "refusals").mkdir(parents=True, exist_ok=True)
            (rd / "meta" / "refusals" / f"{spec.step}.json").write_text(
                json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except OSError:
            pass
        print(f"::error::refused: {rec['reason']} - this step has nothing to work on and will not report done",
              file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

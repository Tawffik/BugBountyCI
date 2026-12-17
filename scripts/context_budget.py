#!/usr/bin/env python3
"""One number for a run: the largest context any single model call carried.

Why: the method work measured 8% true positives at 27k tokens against 1% at 100k, same model and target, so a unit
should carry 25 to 30k and be split past 40k. The door records `context_tokens` on every call it makes, in
`meta/fence-events.jsonl`. Nobody was reading it, and a number nobody can find is a number nobody checks.

This writes `meta/context-tokens.json` with that maximum and prints one line. It reads only the run's own events
file, invents nothing, and says `null` rather than 0 when there were no calls - a run with no model calls has no
context figure, and 0 would read as a very efficient run.

No events file has two meanings, and this step used to call both of them red. On run 50055378509 the run was refused
at its scope step, steps 62 to 71 were skipped, no model step ever ran, and this script exited 1 - so a stage the run
never reached was reported as a stage that failed. Run 50032674405 is the same shape at a cancel. So with the steps
context in hand:

  never_ran   no events file, and no model-carrying step finished. The stage was never reached: neither a pass nor a
              failure, and the run's verdict is unaffected. Exit 3, and the file says why.
  failure     no events file, and a model-carrying step did finish. The door was in the path and recorded nothing,
              which is a defect in this run. Exit 1, red.

Usage: python3 scripts/context_budget.py --results results/<RUN> [--steps-json "$STEPS_JSON"]
Exit: 0 wrote the file (or nothing to write), 1 a model step ran and left no events, 3 never_ran.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

# A unit above this carried more context than the method work says a unit should, and is a split candidate.
SPLIT_ABOVE = 40000

# The steps that make a model call through the door. Phases 2 to 5 are deterministic probes with no model call, so
# they are not here: naming them would make a run that reached only the probes look like a run that reached a model.
MODEL_STEPS = (
    "s_ai_agent_phase_1",
    "s_ai_agent_phase_6_chain_analysis",
    "s_ai_final_security_report",
)

NEVER_RAN = "never_ran"


def read_events(results: Path) -> list[dict]:
    path = results / "meta" / "fence-events.jsonl"
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"kind": "unparseable", "line": line[:200]})
    return rows


def summarise(rows: list[dict]) -> dict:
    calls = [r for r in rows if isinstance(r, dict) and r.get("kind") == "call"]
    sizes = [r["context_tokens"] for r in calls
             if isinstance(r.get("context_tokens"), int)]
    biggest = max(sizes) if sizes else None
    return {
        "schema": "bugbountyci.context_tokens.v1",
        "outcome": "measured" if calls else "no_calls",
        "max_context_tokens": biggest,
        "calls": len(calls),
        "calls_with_context_tokens": len(sizes),
        "split_above": SPLIT_ABOVE,
        "over_split_threshold": bool(biggest is not None and biggest > SPLIT_ABOVE),
        "estimate": "four bytes of prompt per token, from scripts/model_call.py estimate_tokens",
        "note": ("no model call carried a context_tokens field: the door that wrote these events predates the field"
                 if calls and not sizes else
                 "no model calls in this run, so there is no context figure" if not calls else ""),
    }


def model_steps_ran(steps: Optional[dict]) -> tuple[bool, dict]:
    """(did any model-carrying step finish, {step: outcome}). An unknown or absent context answers False."""
    outcomes = {}
    for sid in MODEL_STEPS:
        entry = (steps or {}).get(sid) if isinstance(steps, dict) else None
        outcome = ""
        if isinstance(entry, dict):
            outcome = str(entry.get("outcome") or entry.get("conclusion") or "").strip().lower()
        outcomes[sid] = outcome or "absent"
    return any(o == "success" for o in outcomes.values()), outcomes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", required=True, help="results/<RUN> directory")
    ap.add_argument("--steps-json", help="JSON of the GitHub steps context (toJSON(steps))")
    args = ap.parse_args(argv)
    results = Path(args.results)
    events = results / "meta" / "fence-events.jsonl"

    if not events.is_file():
        steps = None
        if args.steps_json:
            try:
                steps = json.loads(args.steps_json)
            except ValueError:
                steps = None
        ran, outcomes = model_steps_ran(steps)
        if steps is not None and not ran:
            record = {
                "schema": "bugbountyci.context_tokens.v1",
                "outcome": NEVER_RAN,
                "max_context_tokens": None,
                "calls": 0,
                "split_above": SPLIT_ABOVE,
                "model_steps": outcomes,
                "note": (f"no fence events at {events} and no model-carrying step finished "
                         f"({', '.join(f'{k}={v}' for k, v in outcomes.items())}), so no model call happened and "
                         f"there is no context figure. The stage was never reached: not a pass, not a failure."),
            }
            out = results / "meta" / "context-tokens.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            print(f"context_tokens: {NEVER_RAN} - no model-carrying step ran in this run "
                  f"({', '.join(f'{k}={v}' for k, v in outcomes.items())}), so there is nothing to report")
            return 3
        print(f"no fence events at {events} and "
              f"{'a model-carrying step finished' if ran else 'the steps context was not supplied'}: "
              f"the door was in the path and recorded no call, so there is no context figure", file=sys.stderr)
        return 1

    summary = summarise(read_events(results))
    out = results / "meta" / "context-tokens.json"
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["max_context_tokens"] is None:
        print(f"context_tokens: none recorded ({summary['note'] or 'no calls carried the field'})")
    else:
        print(f"context_tokens: max {summary['max_context_tokens']} over {summary['calls_with_context_tokens']} "
              f"call(s){' - over the %d split threshold' % SPLIT_ABOVE if summary['over_split_threshold'] else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

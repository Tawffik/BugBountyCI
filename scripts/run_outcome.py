#!/usr/bin/env python3
"""run_outcome - four words for what happened to a run and to each stage in it.

Three of them existed already in `collect_phase_integrity_flags` (ran and passed, ran and failed, never ran because
the run stopped) and the phase failure gate grew a second opinion beside them: it called a cancelled run a failure,
because a cancelled step arrives in the steps context as `outcome=cancelled` and the gate turned every non-success
outcome into an error. Run 50032674405 is the case: cancelled at step 21 of 92, its own conclusion `cancelled`, and
the Phase Failure Gate concluded `failure` - a verdict the run did not earn.

    pass        ran and finished clean
    failure     ran and did not finish clean
    never_ran   never ran because the run stopped first - neither a pass nor a failure
    cancelled   the run itself was cancelled
    no_input    the run finished, and a step had nothing to work on: the target produced nothing, which is a fact
                about the target and not a broken run. Red stays for the case where the upstream stage said it
                produced rows and the file does not have them.

`never_ran` is a stage state; `cancelled` is the run's. A cancelled run reports `cancelled` and names what it never
reached, and its stages that never ran are `never_ran`. Everything else keeps `failure`.
"""
from __future__ import annotations

from typing import Iterable, Mapping

PASS = "pass"
FAILURE = "failure"
NEVER_RAN = "never_ran"
CANCELLED = "cancelled"
NO_INPUT = "no_input"

_STATES = (PASS, FAILURE, NEVER_RAN, CANCELLED, NO_INPUT)


def _outcome(step: object) -> str:
    if not isinstance(step, Mapping):
        return ""
    return str(step.get("outcome") or step.get("conclusion") or "").strip().lower()


def run_state(steps: Mapping | None) -> str:
    """The run's own state, from the GitHub steps context: any cancelled step means the run was cancelled."""
    outcomes = [_outcome(v) for v in (steps or {}).values()]
    if "cancelled" in outcomes:
        return CANCELLED
    if any(o == "failure" for o in outcomes):
        return FAILURE
    return PASS


def stage_state(outcome: str, run: str = PASS) -> str:
    """One stage's state. A stage the run never reached is `never_ran`, whatever its own outcome says."""
    outcome = (outcome or "").strip().lower()
    if outcome == "cancelled":
        return NEVER_RAN
    if outcome in ("skipped", "neutral", "") and run == CANCELLED:
        return NEVER_RAN
    if outcome in ("success", "skipped", "neutral", ""):
        return PASS
    return FAILURE


def never_reached(steps: Mapping | None) -> list:
    """The stages the run did not reach, in the order the workflow lists them.

    The steps context is a map, so its order is the workflow's own order in practice; this keeps that order rather
    than sorting, because "cancelled at step 21, and steps 22-92 were never reached" is the sentence a reader needs.
    """
    out = []
    for sid, st in (steps or {}).items():
        outcome = _outcome(st)
        if outcome in ("cancelled", "skipped"):
            out.append(sid)
    return out

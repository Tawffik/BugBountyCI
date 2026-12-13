# Fault injection: recorded failing runs

One file per fault in `tests/fault_transcripts/`. Each one is a run that failed,
recorded with the three things that make it evidence rather than a screenshot:

* **the input that produced it** - `input.fault`, the step's real exit code, and
  whatever the step itself said;
* **the stage that swallowed it** - `stage.step_id` plus `swallowed_by`, which
  names the mechanism (`continue-on-error: true`, or a step that reports the
  problem and returns 0);
* **the gate line that should have fired** - `expected_gate_line`, quoted from the
  gate's own output, with `expected_gate_exit`.

Plus the state the run left behind (`steps_context`, `phases`, `phase_failures`,
`health_overall`), so the verdict can be replayed.

`tests/test_fault_transcripts.py` rebuilds that state in a temp directory and runs
`scripts/phase_gate.py` against it. It asserts the exit code and the sentence. A
transcript that is printed but never checked is a screenshot; the replay is the
test.

## Regenerate

```
git clone <this repo> /tmp/bbc && cd /tmp/bbc
python3 tests/fault_injection/fault_inject.py \
    --repo /tmp/bbc --out /tmp/fi --transcripts tests/fault_transcripts
python3 -m pytest tests/test_fault_transcripts.py -q
```

The harness reads the steps out of `.github/workflows/zero-track-hunter.yml`,
renders the `${{ }}` expressions to concrete values, and runs each one with
`bash --noprofile --norc -eo pipefail` in a throwaway copy of the repo. It needs
no network, no scanner tools and no runner.

## What a transcript is not

* **It is not a runner result.** The steps context is synthesized from the step's
  real exit code: non-zero becomes `outcome=failure`, a kill becomes
  `outcome=cancelled`. That is what GitHub reports, but GitHub did not report it.
  `recorded_on` says so in every file.
* **It does not cover the ceiling trap.** The harness kills with SIGKILL, which
  cannot be trapped, so the TERM trap on the long steps never fires here. Those
  transcripts are carried by the step-outcome rule.
* **It is not one per stage of the workflow.** Six recorded failing runs is not
  coverage of 83 stages, and anyone reading "six recorded failing runs" should not
  conclude the pipeline is covered. There are six, one per class of failure that
  was measured on 2026-12-13, plus a control. Adding a stage means adding a
  scenario to `fault_inject.py`, regenerating, and letting the replay check it.

## When the workflow changes

Each transcript pins the two things the replay depends on: the sha256 of the gate
step's body, and the sha256 of the list of step ids. The replay test compares both
with the workflow on disk and **fails** when either has moved, naming the file and
the command to regenerate. It does not warn and it does not silently test against
a workflow that no longer exists: a transcript that does not pin its input is a
claim about a run rather than a test.

An edit the replay does not depend on - a comment, a step's `timeout-minutes`, a
new step with its own id - does not trip it, because the pin covers the gate body
and the id list rather than the whole file. Both behaviours are checked by hand:
appending a comment to the workflow leaves 19 tests passing, and changing one
character of the gate step fails the pin test for every transcript.

## Adding a scenario

Add a `sc_<name>` function to `fault_inject.py` that returns a dict with `gate`
(from `phase_failure_gate`), `fault`, `step_exit` and `gha`, and append it to
`SCENARIOS`. The transcript is written automatically; the replay test picks it up
by glob.

## 2026-12-13 — The gate now covers its own failure (runs 49163796342, 49164164155, 49164433473, 49164697001)

Item 7 closed on a real runner. BugBountyCI is public again and `CI Tests` ran
green: run **49163796342**, `workflow_dispatch`, head
**6205c0b926e368efde390ed97e14c4f50f9269a4**, conclusion **success**, two jobs
(`workflows` 10 steps, `pytest` 12 steps), every step success. Verified from the
runs API, not the UI. That run still skipped 42 scope-record assertions.

**Those 42 execute now.** Run **49164164155** (`push`, head
**7677cbc1b10e8f927a69ce9925576d34f8c20d74**) is success with 367 passed and no
skip count: the scope records live in a private repository, CI clones them with a
read-only deploy key, and the clone fails closed if it cannot read them.

### The first live red, and the green that followed

A deliberately failing test was pushed to main (commit **75deb66**, a directory
`tests/test_deliberate_red.py/` created by mistake holding one file that asserts
`1 == 2`). The suite turned the run red: run **49164433473**, conclusion
**failure**, job `pytest` failed at the step **Run regression suite**, and every
later step in that job was skipped. The revert (commit **349fc55**) produced run
**49164697001**, conclusion **success**, both jobs green, no failed steps, and the
deliberate file is gone.

That is the difference this entry exists to record: before tonight, "a broken test
turns CI red" was demonstrated by two negative controls on a laptop. It is now
demonstrated on the runner, with both runs linked.

What CI enforces from here, on every push to `main` and every pull request
(`ci-tests.yml` `on:` - not on every branch): the regression suite
(`python3 -m pytest tests/ -q`, `set -o pipefail`, no `continue-on-error` anywhere
in the workflow), Python syntax with warnings as errors, shell syntax, the
data-flow analyzer self-check, the payload drift gate, and actionlint.

The Phase Failure Gate landed the same night (`scripts/phase_gate.py`, every step
now carries an `id:`):

- the gate fails on any step whose raw `outcome` is `failure` or `cancelled`, so
  `continue-on-error: true` can no longer hide one;
- an absent `logs/phase_failures.txt` is itself a failure;
- the pipeline health verdict `BROKEN` fails the run;
- `count()` returns `None` on a read error and the funnel renders `⚪ ABSENT`
  instead of a clean `0`;
- the critical phase list widened to `dns_resolve`, `gate_live`, `gate_urls` and
  `github_recon`, and `not_configured` counts;
- 29 long steps trap TERM and record the ceiling.

Why it exists: six faults were injected into the pipeline the same night - a
broken scope step, a broken phase write, a step killed at its ceiling, a removed
tool, a removed key, and a step exiting 1 behind `|| true`. Before the gate change
five of the six left the run green, the funnel printed `✅ 0` for stages that never
ran, and the gate printed "every core tool invocation exited 0" in a run where
none of those tools ran.

Proof that the gate reacts, in the repository: `tests/fault_transcripts/` holds six
recorded failing runs plus a control, replayed by `tests/test_fault_transcripts.py`
against `scripts/phase_gate.py` (19 tests). **The transcripts are offline**: the
steps context is synthesized from each step's real exit code, and every file says
so in `recorded_on`. The ceiling trap has been fired, and it does not run. Run 49165869841 (workflow
Ceiling trap check, .github/workflows/ceiling-trap-check.yml) put a step under
timeout-minutes: 1 with the same TERM trap the 29 long steps carry, and slept 300s.
The runner killed the step and the trap never executed. The run's own annotations:

  The action 'Deliberate ceiling overrun (timeout-minutes: 1, sleeps 300s)' has timed out after 1 minutes.
  CEILING TRAP DID NOT FIRE - a step killed at its ceiling cannot record the kill

So a kill at the ceiling is recorded by the step-outcome rule in phase_gate.py
(outcome=cancelled fails the run and names the step), not by the trap. The 29 trap
lines in zero-track-hunter.yml cannot fire and should be removed rather than left
to imply coverage they do not have.

# The CI verdict: it runs, and nothing reads it

Measured 2026-12-16 00:58 EET against `Tawffik/BugBountyCI` through the GitHub API
(workflow runs per sha, check-run annotations, branch protection endpoint), and
cross-checked by running the same suite locally.

## The two questions, answered

**Does CI run the suite on push?** Yes. `.github/workflows/ci-tests.yml` triggers on
`push: branches: [main]`, `pull_request` and `workflow_dispatch`; every push tonight
has a run of its own, keyed to its sha:

| created (UTC) | sha | conclusion |
|---|---|---|
| 22:57:20 | c643e5d | (running) |
| 22:56:46 | e24e4d9 | (running) |
| 22:56:13 | 2dbcf95 | cancelled |
| 22:51:52 | 0a590dc | success |
| 22:48:42 | b520f6a | failure |
| 22:46:29 | 4c83e40 | failure |
| 22:41:26 | cd239ad | failure |
| 22:41:17 | 0fbf5c0 | cancelled |
| 22:39:58 | d940f2c | failure |
| 22:35:40 | f65e948 | failure |
| 21:34:41 | 4fde672 | failure |

**Is the verdict read?** No. `GET /repos/Tawffik/BugBountyCI/branches/main/protection`
returns `404 Branch not protected`. Nothing requires the check to pass, so a red run
lands on main like a green one. Seven of the eleven completed runs above are red, and
pushes continued through all of them.

So the answer is neither "CI is not running" nor "CI is not reporting": it runs, and it
reports, and the report is not on any path that can stop anything.

## What it is red about, from CI's own annotations

`scripts/ci_pytest_report.py` writes each failing test id as a check-run annotation on
failure, so the red run names itself without anyone reading the log. Run 49667141801
(sha b520f6a) carries:

- `tests/test_recon_stage_status.py::test_the_phase_is_not_ok_when_a_collector_came_back_empty`
  - "a collector that had input and returned nothing must not leave the phase green"
- `tests/test_handoff_lead_identity.py::test_the_refused_count_carries_its_reason`
- `tests/test_handoff_lead_identity.py::test_a_lead_whose_host_is_out_of_scope_is_refused_not_stripped`

The same three fail locally at `2dbcf95` and at `e24e4d9` (474 passed, 54 skipped, 3
failed, 36 s, no network). They are not environment-dependent: CI and a local run agree
on the ids.

## What each fix costs

1. **Make the verdict binding.** Protect `main` and require the `pytest` check. Cost:
   every lane currently pushes straight to main, so this stops every lane until its
   suite is green - which is the point, but it is the owner's call on his own repo, not
   a lane's, and it would block tonight's work until the three below are fixed.
2. **Make red visible where lanes read.** The board already says a lane lands its own
   work; it does not say a lane checks the run for its own sha before it stops. That is
   a one-line rule and it needs no setting changed.

Neither is done here. This file is the measurement, not the change: enabling branch
protection would have blocked every lane mid-cycle, and that decision belongs to the
owner.

## Where the two gates that judge this run actually sit

Not part of the CI question, but found while wiring the audit, and it changes what a
green run means.

`build_funnel_gate.py` (GATE_0) and `build_quality_gate.py` (QUALITY_GATE) are not
invoked by any workflow step. Their only caller is `run_rrp_triage_bundle.sh`, whose
only caller is `pipeline_health_report.sh` line 630, and that line ends `|| true`:

    bash scripts/run_rrp_triage_bundle.sh "results/${TIMESTAMP}" "${TARGET}" || true

Neither `main()` can return non-zero on any path, so even there they cannot stop
anything. Their verdicts are text in `triage/GATE_0.md` and `meta/quality_gate.json`,
read by a human or by whatever greps them. That is why the two defects fixed in
`e24e4d9` mattered: a gate that cannot fail is read by a person, and a person reading
"PASS" over an empty tree has no way to tell it from a measured clean run.

It also puts a bound on what "the funnel gate says FUNNEL_OK" can mean in any record:
the gate is not on the run's critical path, and the run's own verdict does not depend
on it.

## Population count (method and its bias)

`scripts/instrument_audit.py`, at the head of this commit:

    invoked scripts: 106     every scripts/* that a workflow calls, plus every sibling a
                             called shell wrapper calls (iterated to a fixed point, shell
                             comments stripped)
    checks (a refusal path in source): 23
      no planted case:                    13
        of which no test names it at all:  4
      cannot say not-measured:            15
      found off:                           2
      planted AND not-measured:            5
    verdict but cannot refuse:            18

Four checks carry a mutation that switches them off, and each one's planted case goes
red: build_quality_gate, build_funnel_gate, phase_gate, assert_positive_control
(`python3 scripts/instrument_audit.py --mutate-all`).

Bias, stated because it cuts both ways:

- "Planted" is detected by refusal language in a test that names the script, so a test
  that asserts on output text instead of an exit code is counted as missing one. The 13
  is an upper bound on the real gap.
- The 4 with no test naming them are not heuristic: nothing in `tests/` mentions them.
- The 18 "verdict but cannot refuse" is a regex over source, so it includes scripts that
  print a verdict word and are meant to be advisory. It is a list to read, not a defect
  count.
- The population is what the workflows call, so a check that runs only by hand is not in
  it at all. That is a hole in the denominator, not in the checks.

# Did the workflow's last run actually start?

Measured 2026-12-16 01:05 EET through the GitHub API, `scripts/ci_liveness.py`, across the
six estate repositories. For each workflow: its last run, and the number of steps in that
run's jobs. A run with zero steps is a job the runner never started - the account's Actions
spending limit, a disabled runner, a billing change - and it is indistinguishable from a
green workflow to anyone reading the repository.

    repo                      workflow                            verdict     last run              steps
    BugBountyCI               Ceiling trap check                  RAN         2026-12-13T21:33:41Z  9
    BugBountyCI               CI Tests                            RAN         2026-12-15T23:04:47Z  22
    BugBountyCI               Optional Dorking (RRP-4)            RAN         2026-12-08T23:17:26Z  9
    BugBountyCI               Lab positive control                RAN         2026-12-15T23:04:47Z  9
    BugBountyCI               self-heal-zero-track-workflow       RAN         2026-12-15T20:39:24Z  9
    BugBountyCI               sengi-probe                         NEVER RUN   -                     -
    BugBountyCI               watch-programmes                    RAN         2026-12-15T18:21:35Z  9
    BugBountyCI               Zero Track - AI Autonomous Hunter   RAN         2026-12-15T21:16:45Z  92
    zero-track-harness        agent-written                       ZERO STEPS  2026-12-12T02:47:36Z  0
    zero-track-harness        scope-check                         ZERO STEPS  2026-12-15T23:05:29Z  0
    zero-track-harness        smoke                               ZERO STEPS  2026-12-12T02:47:36Z  0
    zero-track-harness        stages                              ZERO STEPS  2026-12-14T21:15:03Z  0
    zero-track-harness        video-render                        RAN         2026-12-05T18:07:30Z  13
    bounty-targets            capture                             ZERO STEPS  2026-12-15T14:03:07Z  0
    bounty-targets            fetch                               ZERO STEPS  2026-12-08T15:28:10Z  0
    bounty-targets            gates                               NEVER RUN   -                     -
    bounty-targets            harness                             RAN         2026-12-08T23:50:21Z  33
    bounty-targets            loop                                ZERO STEPS  2026-12-14T19:57:59Z  0
    bounty-targets            measure                             ZERO STEPS  2026-12-07T16:45:57Z  0
    bounty-targets            programme registry                  ZERO STEPS  2026-12-12T23:56:50Z  0
    bounty-targets            snapshot                            ZERO STEPS  2026-12-14T20:38:38Z  0
    bounty-targets            watch-programmes                    ZERO STEPS  2026-12-15T18:14:04Z  0

**22 workflows across 6 repositories. 13 whose last run never started a step.** web-security-lab,
bounty-estate and scope-data hold no workflows, so they contribute nothing either way.

What that means for the estate, in the order it hurts:

- **bounty-targets runs on a schedule and does not run.** `capture`, `fetch`, `loop`, `measure`,
  `programme registry`, `snapshot` and `watch-programmes` are all zero-step. If the estate's
  scheduled fetching is one of those, the records have been frozen since the last zero-step run
  began, and every "nothing new" reading taken from them is a reading of nothing.
- **zero-track-harness**: four of five workflows never start, including the `scope-check` written
  tonight (its run at 23:05:29 has zero steps). That is why the scope check was moved toward
  BugBountyCI's CI, where jobs do start.
- **BugBountyCI is the only repository whose workflows execute.** All seven that have ever run
  have steps; `sengi-probe` has never run at all.

## The check itself

`scripts/ci_liveness.py --repo owner/name [--repo ...]`, exit 0 when every workflow's last run
had steps, 1 when any did not, 2 when the API could not be read - never 0, because an unreadable
answer is not a clean one. It needs `GITHUB_TOKEN` or `GH_TOKEN` and network.

Its own limitation, stated because this lane's rule is that a check says what it cannot see: it
has **no planted case yet**. It cannot be proved offline - the API is the subject - so the next
step is a fixture mode that reads two canned API responses (one run with steps, one with zero)
and asserts the verdicts. Until that exists, this check is in the population count as
"no planted case", which is exactly where it belongs.

# Estate audit — pass 1, 2026-12-16

**Deliverable.** One table: check, repo, status, commit. Status is one of `PROVED BY
MUTATION` (with the mutation named), `NOT-PROVED` (the check is decoration), or
`CANNOT-MUTATE` (with the reason; never counted as a pass). A pass is clean when it has no
`NOT-PROVED` row **and** every `CANNOT-MUTATE` row has either been removed or explained.

**Reproduce it:** `python3 scripts/estate_audit.py` (exits non-zero when any check fails to
refuse its mutation; `CANNOT-MUTATE` is printed and does not redden the pass on its own).
It works on copies in a temp directory; nothing outside the copy changes.

## Scope: what "every repository" means here

Measured on the account: **101 repositories** (`github.com/Tawffik?tab=repositories`,
1–6 of the paginated list). The pipeline names **12** of them (`grep -rhoE
'Tawffik/[A-Za-z0-9._-]+'` over this tree): BugBountyCI (48 references), bounty-targets
(10), VulnRadar (6), security-research-agent (5), scope-data (5), zero-track-harness (3),
web-security-lab, superdrug-bounty, hunter-runner-public, and three `.git` duplicates.

Three of those carry the pipeline itself:

| repo | visibility | what it holds | read this pass |
|---|---|---|---|
| BugBountyCI | public | the workflow, the gates, the tests | **in full**, from a clone |
| bounty-targets | private | the record, the radar board, 86 gates | its README + gate state only |
| scope-data | private | the published scope records | not read (no copy in this box) |

The other 98 repositories are **not audited by this pass** and are not claimed clean: no
evidence connects them to the hunt pipeline. If they are in scope, say so and the pass
extends to them; auditing them without that instruction would be 98 rows of "not read"
dressed as an audit.

## What this pass found and fixed

| # | defect | evidence | fix |
|---|---|---|---|
| 1 | `main` was red: `test_no_deprecated_action_pins` failed on `actions/checkout@v4` in the three workflows added during the night (`request.yml`, `sweep.yml`, `scheduled-hunt.yml`) | CI Tests runs on `45fe32c72` and `bc46a1567`, both `conclusion: failure` | **d4caadf** — pinned `@v7`; `tests/test_workflows.py` 9 passed |
| 2 | `test_active_workflows_cannot_write_contents` was red and the obvious repair was an allowlist, which is decoration | same runs | **tests commit** — the rule became checkable: a contents-writing workflow must be dispatch-only and may only commit under `evidence/`, with three planted cases proving it refuses a push trigger, a commit to `scripts/`, and `git commit -a` |

## The table

Every row below is executed by `scripts/estate_audit.py`. `control` is the unmutated tree
(the check must be green there, or its going red proves nothing); `mutation` is the single
edit that breaks the mechanism the check guards.

| check | guards | mutation | control | verdict | evidence |
|---|---|---|---|---|---|
| `python3 scripts/assemble_workflow.py --check` | an edit to the committed workflow that the payload would overwrite | append one comment line to the committed workflow, which the payload would overwrite | parts=7 payload_bytes=424576 current_bytes=424576
payload_sha256=0e03d69f48b35b338d619465ad2d0267008d98716132f0c2abee3c1ab3752b7f
current_sha256=0e03d69f48b35b338d619465ad2d0267008d98716132f0c2abee3c1ab3752b7f
MATCH
 | **PROVED** | parts=7 payload_bytes=424576 current_bytes=424632 / payload_sha256=0e03d69f48b35b338d619465ad2d0267008d98716132f0c2abee3c1ab3752b7f / current_sha256=ea9a2e63d23c75a8b6eee7f6568ee6f39b11071e3818e5f31eac3d94ddc064b0 / DRIFT: payload differs from committed workflow |
| `python3 -m pytest -q tests/test_stage_io.py::test_committed_contract_matches_the_workflow` | a stage in the workflow that the contract does not describe (and so has no reader check) | delete one stage from docs/STAGE_IO_CONTRACT.json | unmutated: exit 0; 1 passed in 1.71s | **PROVED** | =========================== short test summary info ============================ / FAILED tests/test_stage_io.py::test_committed_contract_matches_the_workflow / 1 failed in 1.74s |
| `python3 scripts/stage_io.py check --contract docs/STAGE_IO_CONTRACT.json --results-dir <tree> --strict-handoffs` | a stage that declared an output and left nothing on disk | an empty results tree: every declared output removed at once | non-strict default on the same empty tree: exit 0; stage_io: 254 outputs and 373 inputs checked against docs/STAGE_IO_CONTRACT.json; 0 failure(s), 329 warning(s) | **PROVED** | ::warning::stage_io: s_export_agent_handoff declares run-summary.json as an output; the file is absent at the end of the run (stage status: no phase record) / stage_io: 254 outputs and 373 inputs checked against docs/STAGE_IO_CONTRACT.json; 144 failure(s), 254 warning(s) (144 handoff failure(s), strict mode) |
| `python3 scripts/phase_gate.py --results-dir <tree> --steps <json>` | a run that reported nothing while claiming it measured the target | an empty results tree (no phase log, no health record, no stage output) | n/a: the gate has no clean-tree control here, so only the refusal is measured | **PROVED** | ::error::logs/phase_failures.txt was never created - the failure log itself did not report, which is not the same fact as no failures / ::error::meta/pipeline_health.md was never written - check 4 (health not BROKEN) had no subject, so this run cannot claim its health is clean / phase failure gate: 2 reason(s) - see above |
| `python3 -m pytest -q tests/test_stage_io.py` | a stage that stated a positive count and left a 0-byte file (the all.txt defect) | disable the rule in scripts/stage_io.py: the nonempty branch becomes unreachable | unmutated: exit 0; 14 passed in 1.75s | **PROVED** | =========================== short test summary info ============================ / FAILED tests/test_stage_io.py::test_emptied_aggregate_fails_the_gate - assert... / 1 failed, 13 passed in 1.84s |
| `python3 -m pytest -q tests/test_workflows.py` | an action pinned to a version the estate has moved past | put actions/checkout@v4 back into ci-tests.yml | unmutated: exit 0; 10 passed in 1.79s | **PROVED** | =========================== short test summary info ============================ / FAILED tests/test_workflows.py::test_no_deprecated_action_pins - AssertionErr... / 1 failed, 9 passed in 1.81s |
| `python3 -m pytest -q tests/test_workflows.py` | a workflow that can commit code while running under its own gates | a dispatch workflow that runs `git add scripts/` and commits | unmutated: the same file with no probe passes (see tests.no-deprecated-action-pins) | **PROVED** | =========================== short test summary info ============================ / FAILED tests/test_workflows.py::test_active_workflows_cannot_write_contents / 1 failed, 9 passed in 1.81s |
| `python3 -m pytest -q tests/test_workflows.py` | a workflow whose header was deleted and which still parses as YAML | delete the concurrency block from zero-track-hunter.yml | unmutated: exit 0 (tests.no-deprecated-action-pins control) | **PROVED** | FAILED tests/test_workflows.py::test_main_workflow_has_concurrency_and_timeout / FAILED tests/test_workflows.py::test_the_workflow_is_still_a_workflow - Asser... / 3 failed, 7 passed in 1.80s |
| `python3 scope/check_lanes.py --self-check` | a host the published scope does not name | not attempted |  | **CANNOT-MUTATE** | exit 1 with BB_SCOPE_DATA unset:     raise ScopeDataMissing( / scope_paths.ScopeDataMissing: BB_SCOPE_DATA is not set. The scope records are not in this repository; point BB_SCOPE_DATA at the directory that holds authoritative_scope.yaml, published_scope.yaml, approvals.yaml and targets-bb.txt. Failing closed.. The records are not in this repository, so the gate has no subject here and its 54 skipped assertions are not evidence either way |

## Measured facts

- **stages**: 88
- **declared_outputs**: 254
- **outputs_with_no_named_reader**: 71
- **of_those_named_elsewhere_in_the_workflow**: 33
- **of_those_named_in_code**: 56
- **outputs_named_nowhere**: 0
- **stages_with_no_declared_io**: 22
- **steps**: 88
- **steps_continue_on_error**: 80

**9 checks audited: 8 proved by mutation, 0 not proved, 1 cannot be mutated here.**
## How many checks ran, and how many could have failed

- **9 checks executed.** 8 were mutated and failed under mutation; 1 could not be mutated
  in this box and is reported as `CANNOT-MUTATE`, not as a pass.
- The claim "this pass is clean" is therefore limited to: *every check in this table that
  can be mutated here was seen to refuse its mutation.* It is not a claim that the estate
  has no defects, and it is not a claim about the 98 repositories not in scope.

## Open defects this pass measured and did not fix

1. **`stage_io check` is warn-only by default.** The same empty results tree gives `0
   failure(s), 329 warning(s)` in the shipped default and `144 failure(s)` under
   `--strict-handoffs`; the workflow input defaults `bb_strict_handoffs` to `false`. A run
   that produced nothing passes this gate. What still catches it is `phase_gate.py`, which
   is proved above to refuse the same empty tree. Flipping the default is the fix and it is
   blocked on separating the 144 into dead reads, order edges and stages that produced
   nothing (HANDOVER-pass2.md).
2. **80 of 88 steps carry `continue-on-error: true`.** The phase gate only sees failures
   written to `logs/phase_failures.txt`, and only nine commands write it
   (`docs/GATE_HONESTY_2026-12-10.md`). A step that dies without writing that file leaves a
   green tick and no record. This cannot be mutated without a live run, so it is stated as
   a measured ratio, not as a proved defect.
3. **22 of 88 stages have no declared IO** (`uses:` actions with no readable shell). For
   those stages question 1 ("does every stage have a consumer") cannot be answered from the
   contract at all; the table records them as "no declared IO" rather than as clean.
4. **71 of 254 declared outputs have no named reader** in the contract. All 71 are named
   somewhere else — 33 in the workflow text, 56 in code — so **none is a proven dead
   output**; the extractor cannot follow loop-variable paths. This number is a work list
   for the extractor, and reporting it as "71 dead outputs" would be exactly the decoration
   this audit exists to refuse.
5. **The scope gate cannot be mutated here.** `BB_SCOPE_DATA` is unset in this box, the
   gate fails closed, and 54 suite assertions skip. Its refusals are therefore unproven in
   this pass.

## Not covered by this pass

- **No live run artifact.** "What is on disk at the end of a run" was measured through the
  gate's own mutation, not against a real artifact from a real run.
- **bounty-targets and scope-data contents.** Private, and no copy exists in this box. Their
  own record says, as of 2026-12-16, that `gates.yml` has never run (workflow 444171284,
  zero runs) and that a local `gate-loop.py --pre-push` answers 59 of 86 gates pass with 14
  blocking red at `origin/main`. That is their number, not a measurement made here.
- **The other 98 repositories** on the account.

## Pass 2 — re-run after the fixes

HEAD `ec45f8b`. `python3 scripts/estate_audit.py` → **9 checks, 8 proved by mutation, 0 not
proved, 1 cannot-mutate.**

Both checks that were red when this pass started are now green as controls *and still refuse
their mutations* — the pins case fails again when `@v4` is put back, and the contents case
fails again when a `git add scripts/` workflow is planted. A fix that turned the check off
instead of satisfying it would show up here as `NOT-PROVED`, and did not.

**CI on the fixed HEAD is green**: [run 49729525519](https://github.com/Tawffik/BugBountyCI/actions/runs/49729525519)
on `ec45f8b71`, `conclusion: success`. The three CI runs before it on this branch were
`failure` (`45fe32c72`, `bc46a1567`) or cancelled by the next push.

### One more disagreement, found while reading the guidance the gates enforce

`CONTRIBUTING.md` tells a contributor adding a step to *"create empty output files even on
skip (so downstream `wc`/`cat` do not error)"*. `stage_io.py` treats exactly that file as a
contradiction when the stage also stated a positive count, and its own docstring says the
`urls/all.txt` defect survived because an empty file at the end of a run looked like a clean
target. Both rules are reasonable alone and they cannot both be right. This is the
"two records disagree" class the night kept producing, and it is not fixed here: the
guidance needs to say "write the file and record the skip in the phase record", which is
what the gate can then check. Recorded, not repaired.

## Pass 3 — the tenth check, and the sweep across the account

### The tenth check: a step allowed to fail must leave a record

`continue-on-error: true` means the step's failure does not fail the job. Measured: **79 steps
carry it, 9 write `phase_failures.txt`, 70 can fail with nothing in the record.**
`scripts/continue_on_error_ledger.py` generates `docs/CONTINUE-ON-ERROR.md` and publishes
`unrecorded: 70`; `tests/test_continue_on_error.py` refuses a stale ledger and refuses a silent
step, a bare `# allowed-failure:` marker, and a step that records nothing. Proved by mutation:
append an unjustified `continue-on-error` step to the workflow and `--check` goes red with
`docs/CONTINUE-ON-ERROR.md is stale against .github/workflows/zero-track-hunter.yml`.
Commits: 18caf53, 16c8e12, 8430cfa. **PROVED BY MUTATION.**

That makes **10 checks: 9 proved, 0 not proved, 1 cannot-mutate.**

### The workflow sweep: 101 repositories

Measured through the GitHub contents API (no clone): **34 repositories have
`.github/workflows`; 67 have none.** "No workflow" is a result — those 67 cannot be part of
any claim that the estate's CI runs anything.

Run history, measured for 13 of the 34 before the unauthenticated API budget (60 requests an
hour) ran out:

| repo | runs | last run |
|---|---|---|
| BugBountyCI | 525 | 2026-12-16 success |
| Tawffik.github.io | 80 | failure |
| security-research-agent-lite | 41 | 2026-11-29 success |
| llm-security-guard | 10 | 2026-12-15 success |
| ARTEX | 7 | failure |
| evidence-bench | 6 | 2026-12-15 success |
| Agentic-Bug-Hunter-claim-grounding | 6 | failure |
| predeploy-security-checks | 5 | 2026-12-02 success |
| hunter-runner-public | 3 | 2026-12-13 success |
| zero-track-harness-public | 2 | 2026-12-16 failure |
| **pocketpal-ai** | **0** | **never ran, 4 workflows** |
| **ARTEX-Ultra** | **0** | **never ran, 6 workflows** |
| **shannon** | **0** | **never ran, 5 workflows** |

Three repositories carry workflows that have never executed once, and four more have a failing
latest run. The 21 unmeasured repositories are not clean: the API budget ran out, and the
authenticated path has no tool in this box.

**Not measured at all:** the third question — does a repository commit something that no other
repository or job reads. That needs a cross-repo read of what each workflow writes, which the
contents API does not give; it is the next pass's work, not a result.

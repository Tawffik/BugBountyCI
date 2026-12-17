# The report a lane reads first, re-measured on the run it was written for

Run **50057082301** (target `www.ifood.com.br`, artifact `results-50057082301-73`). Its `triage/final_report.md` said,
at 14:11:56Z:

> **run_state:** `COMPLETED_WITH_COLLECTION_GAPS` - the scan completed and the collection was incomplete: dorking_optional,
> github_exposure_slice, github_recon, nuclei, tls_absorb, tls_san did not collect. Read a zero here as a gap in
> collection, not as an empty target.

and its next steps were "1. Open `triage/GATE_0.md`, 2. Open `triage/EASY_WINS.md` ...". The run had been stopped by the
pre-AI fence gate at step 62 of 98; the AI half never ran; nothing in that artifact measured the target.

## Why the previous fix could not fire

The fix from this morning read the phase failure gate's `meta/run_outcome.json`. On a real run that file does not exist
when the report is built:

| Step | What it does |
| --- | --- |
| 80 `s_pipeline_health_report` | `pipeline_health_report.sh` -> `run_rrp_triage_bundle.sh` -> `build_run_final_report.py` |
| 92 `s_upload_results_artifact` | uploads the tree, so this is the last thing the artifact can carry |
| 94 `s_phase_failure_gate` | writes `meta/run_outcome.json` |

The unit test passed because it wrote the file itself. The pipeline never does. A fix that reads a file written two
steps later is a fix that cannot fire, and only re-running it on the real artifact shows that.

## The fix

The steps context is in every step, and it is the same evidence the gate reads. `build_run_final_report.py` now takes
`--steps-json`, derives the verdict through the same instrument the gate uses (`phase_gate.step_states`, so one rule and
one reader), and prefers the gate's own record when a lane re-runs it over a finished artifact. The workflow hands the
context to the health-report step (`STEPS_JSON: ${{ toJSON(steps) }}`), and the triage bundle forwards it.

## Re-measured on the same artifact

Command, against a copy of run 50057082301's artifact with the steps context reconstructed from the run's own job
(93 of 98 steps mapped by name to id, 3 failures):

    python3 scripts/build_run_final_report.py --results-dir /tmp/replay/run --target www.ifood.com.br \
        --steps-json "$(cat /tmp/replay/steps.json)"

Before (the file the run shipped) and after (the same file rebuilt):

| | before | after |
| --- | --- | --- |
| run_state | `COMPLETED_WITH_COLLECTION_GAPS` - "the scan completed ..." | `FAILED` - "the run stopped at `s_data_fence_pre_ai` ... 15 stage(s) never ran, so nothing in this artifact measures the target" |
| verdict line | absent | `failure` - stopped at `s_data_fence_pre_ai`, 15 stage(s) never ran |
| next steps | open GATE_0, open EASY_WINS | fix the stage that stopped the run and re-dispatch; an empty surface is not an empty target |

Fifteen is the right count for this run and not the 76 that a naive reading of the steps array gives: the steps between
62 and 94 that carry `always()` still ran, and only the ones behind the refusal were skipped.

## Commits and tests

`scripts/build_run_final_report.py`, `scripts/run_rrp_triage_bundle.sh`, `zero-track-hunter.yml` (plus the payload
parts), `tests/test_final_report_reads_the_steps_context.py` - five tests: a refused run is `FAILED` and names where it
stopped, a clean context leaves the old sentence alone, a cancelled step is `CANCELLED`, the gate's record still wins
when present, and the workflow hands the context in (so the wiring cannot be dropped silently).

Local suite at this commit: **1054 passed, 58 skipped**.

## Still open

No hunter run has started since 50057082301 ended at 14:12Z, so the AI half - the fence, the door and the three model
calls - is still unmeasured against a live host. The next dispatch is the thing to read.

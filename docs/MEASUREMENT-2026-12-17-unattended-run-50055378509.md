# Run 50055378509: the unattended hunt reaches the scope step, and the scope step refuses the dispatcher's target

Measured 2026-12-17, 14:45-14:55 EET, from the run itself: workflow run **50055378509** (`🎯 Zero Track - AI
Autonomous Hunter`, head `7350b051`), its job **154312149237**, its uploaded artifact
**`results-50055378509-72-ifood`** (80 files), and the log of the dispatcher run **50055315900** (job
154311934990). Every number below names the instrument that produced it.

This is the second unattended start and the first one to get past provisioning. Run 50052180422 died at step 6 on
the scope-secret mismatch (another lane fixed that in `7350b051`); this run got through step 6 and was refused at
step 7.

## What ran

| | |
| --- | --- |
| Dispatched by | `scheduled-hunt.yml`, run 50055315900, job `pick-and-dispatch`, success at 12:42:14Z |
| What it dispatched | `-f target=ifood -f programme=ifood -f hunting_mode=normal`, printed as `target: ifood (ifood)` (dispatcher log) |
| Run started / job finished | 12:42:11Z / 12:42:33Z, 18 s of job (runs API) |
| Steps | 98 in the job: **19 success, 76 skipped, 3 failure** (the job's steps array) |
| Failed steps | 7 `s_verify_target_is_in_authorized_scope`, 82 `s_context_budget`, 94 `s_phase_failure_gate` |
| Phase failure gate | `verdict=failure`, 2 reasons, plus `logs/phase_failures.txt was never created` (job log, 12:42:32Z) |

## The numbers, and what produced each

| Number | Value | Instrument |
| --- | --- | --- |
| Hosts reached | **0** | `live/live.txt` is absent from the artifact and `live/blocked_surface.txt` is 0 bytes; the live-probe step (24 of 98) is `skipped` in the steps array |
| URLs probed | **0** | no `urls/` directory in the artifact; URL collection (step 29) is `skipped` |
| Leads carrying a host | **0** | no `nuclei/findings.jsonl`; `detection/hunter_queue.md` is 636 bytes of operator text with no rows |
| Candidates | **0** | no `ai/` directory in the artifact; phase 1 (step 63) is `skipped` |
| Model calls | **0** | `meta/fence-events.jsonl` is absent; the door writes one row per call |
| Requests sent to the target | **0** | every step that would send a request is in the skipped set, and no `subdomains/`, `urls/` or `nuclei/` directory exists in the artifact |

## What refused, and why

Step 7 refused the dispatch before any request: `##[error]Target is not a valid domain name: 'ifood'` (job log,
12:42:28Z). The hunter's `target` input is a domain and its validator says so; the dispatcher had passed the
programme's slug in that slot.

The refusal is the gate working. The defect is upstream of it: `scheduled-hunt.yml` resolved a programme and then
used its slug as the target, which cannot be one. Its own header says the workflow does not choose a target, and a
slug is not a choice, it is a name that cannot be a target. See defect 33.

The run's artifact also carries a headline that contradicts the run: `triage/final_report.md` says
`run_state: COMPLETED_WITH_COLLECTION_GAPS - the scan completed and the collection was incomplete`. Nothing about
this run completed a scan. See defect 36.

## The kind of nothing

**Nothing looked at.** Not "nothing found": no request left the runner, so there is no statement here about
ifood's surface at all. The artifact's zeros are the run stopping, not the target being empty - which is exactly
what `triage/final_report.md` failed to say.

## Defects this measurement produced

33. The scheduled hunt dispatched the programme slug where the hunter wants a host. Found here, fixed on another
    lane in the same hour: `scripts/pick_host.py` plus the job's self-checkout (`6a0f875`). This cycle's own
    resolution (`scripts/dispatch_target.py`, which refuses unless the record names a host) was withdrawn rather
    than landed - two choosers is the failure the workflow's header names.
34. `s_context_budget` called a stage the run never reached a failure. Fixed: it now reports `never_ran` (exit 3)
    when no model-carrying step finished, and keeps red for a model step that ran and left no events.
35. The Phase Failure Gate reported the 76 skipped steps as clean. Fixed: a step skipped after the run stopped is
    `never_ran`, and the gate says where the run stopped and how many stages are behind that.
36. A refused run's final report said the scan completed. Fixed: the report reads the gate's verdict first and says
    the run stopped, where, and that nothing in the artifact measures the target.

## What is still open

The dispatcher now sends a host, so the unattended path can start a hunt. Two things a reader should carry from this
measurement:

1. **A run covers one host.** `scripts/pick_host.py`'s written rule picks `www.ifood.com.br` for ifood (16 in-scope
   patterns in the authority, 10 excluded, no apex), so the run seeds that host and its subdomains - one of the
   programme's eighteen concrete hosts. The artifact will say `target: www.ifood.com.br`, which is true about what was
   hunted and says nothing about the rest of the programme. Teaching the hunter to seed from the whole host list is a
   discovery-stage change, which this lane's rule says has to be re-measured on the same target before it counts.
2. **The next unattended run is the thing to read.** Run 50055378509 never reached a model step, so every instrument
   from the data fence onward is still unmeasured against a live host on this target.

## Commits

- `scripts/context_budget.py`, `tests/test_context_budget_never_ran.py`, `zero-track-hunter.yml` - defect 34.
- `scripts/phase_gate.py`, `tests/test_gate_a_stage_behind_a_stop_is_never_ran.py` - defect 35.
- `scripts/build_run_final_report.py`, `tests/test_build_run_final_report.py` - defect 36.
- Defect 33 is recorded here and fixed on another lane; nothing of this cycle's version of it is in the tree.

Local suite at this commit: `python3 -m pytest -q` in the repo root, **989 passed, 55 skipped**.

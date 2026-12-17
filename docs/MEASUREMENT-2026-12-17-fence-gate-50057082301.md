# The pre-AI fence gate on run 50057082301: what it asks, whether that is the right question, and what relaxing it would cost

Written 2026-12-17 16:20 EET, in answer to the question that decides whether the estate needs a migration of the recon
layer or a correction to one gate. Nothing here changes the gate.

Run **50057082301**, head `6a0f875b`, target `www.ifood.com.br`, dispatched 12:51:34Z, ended 14:12:04Z, conclusion
failure. Artifact `results-50057082301-73-www.ifood.com.br` (3.9 MB). Every number below names the file it came from.

## What the run collected, and where the number is

| Number | Value | Instrument (path inside the artifact) |
| --- | --- | --- |
| URLs collected | 27,902 | `urls/all.txt`, 27,902 lines |
| URLs kept after the scope check | 27,652 | `urls/all_in_scope.txt`, 27,652 lines (the difference is 250) |
| Live hosts | 6 | `live/live.txt`, 6 lines |
| Subdomains | 1 | `subdomains/all_subs.txt`, 1 line |
| Blocked hosts | 101 | `live/blocked_surface.txt`, 101 lines |
| Parameters | 846 + 146,955 | `urls/params.txt`, `urls/priority_params.txt` |
| Phase records | 36 | `meta/phases/`, 36 files |
| Fence events | **0, and the file does not exist** | no `meta/fence-events.jsonl` in the artifact at all |
| Model calls | 0 | no `fence-events.jsonl`, so the door recorded nothing; steps 63-72 are `skipped` in the job's steps array |

## 1. What the gate was written to prevent, in its own words

`scripts/data_fence_gate.py:2`:

> a lane that read target content and then acted without the taint check is red, not warned.

The red conditions, `data_fence_gate.py:15-22`:

> Red (fail closed) when a read is followed by a call that was not put through the taint check; when a tainted call
> spent money, sent data, changed scope or widened the target set; when a tainted call contacted a host the plan never
> named and was allowed anyway; and when a tainted refusal was not recorded as a finding candidate.
>
> One shape is permitted while tainted, and only one: `send_data` with `wrapped: true` and `plan_named: true` to a host
> the plan named. That is the model door (`scripts/model_call.py`) ... `spend_money`, `change_scope` and
> `widen_targets` are never permitted, and a `send_data` without both flags is red - the shape has to be exactly this
> one.

The step that stopped this run, `.github/workflows/zero-track-hunter.yml:4373-4379`:

> the fence's gate used to sit at the end of the run, which made it a post-mortem - it told you a run had been
> unfenced instead of stopping it. This one runs before the first AI phase, and it stops the run: the AI phases read
> target content and send it to a model, and they do it with urllib inside their own heredocs, not through
> `scripts/fence_http.py`. Until they do, a run whose target reads left no fence log does not get to reach a model at
> all.

That sentence is now stale in one half: **the AI phases no longer call urllib inside their heredocs.** They call
`scripts/model_call.py` (`s_ai_agent_phase_1` at :4432, phase 6 at :5328, the final report at :5491), which is the door
the same paragraph was written to force them through.

## 2. `read_target` is a proxy, not the direct test - and the gate asks for a row only the door can write

The threat is target text reaching a model as instructions. The direct test of that is at the door, and it exists:

- `model_call.compose()` and `model_call.inline_contexts()` wrap every context block with `data_fence.Fence.read` and
  record a `read_target` event with `"wrapped": true` for each block (`model_call.py:104-141`).
- `model_call.call()` counts the fence marks in the composed prompt and refuses when they do not match the blocks the
  caller claimed: `refused: "unwrapped_prompt"`, recorded as a finding candidate, not sent
  (`model_call.py:186-196`).
- In `wrapped` mode (the workflow default, `zero-track-hunter.yml:247`) the only permitted tainted action is
  `send_data` with `wrapped: true, plan_named: true`, which is exactly the shape `data_fence_gate.check` accepts
  (`data_fence_gate.py:60-66`).

`read_target` tests something else: whether the pipeline's own HTTP reads went through `scripts/fence_http.py`. That is
a claim about the *deterministic* layer's provenance, and it is a much larger claim than the one the model-injection
threat needs.

**And the gate cannot see the rows it asks for.** The door writes `read_target` when it wraps a block, and the door runs
inside steps 63 to 72. The gate runs at step 62. So on any run where the AI phases are the only fenced reader, the
pre-AI gate is unsatisfiable by construction.

The other fenced reader is `scripts/recon_stage.py:568`, its single `_fenced_get` call site. That step is **off by
default**: `BB_RECON_STAGE: ${{ github.event.inputs.bb_recon_stage || 'false' }}` (`zero-track-hunter.yml:242`), and
step 16 is `skipped` on this run. So the run had no reader that could write a `read_target`, which is why the file does
not exist - not because anything read a target unfenced.

## 3. What breaks if the requirement is relaxed to the door's guarantee

**Nothing that the door does not already cover, for the model-injection threat.** All three model steps build their
target text through `_ctx()`/`rf()` placeholders (`<<<CTXn>>>`) and pass them to the door, which wraps each block and
records it: phase 1 at :4452-4485, phase 6 at :5332-5345, the final report at :5495-5508. And no model output steers a
network action in this pipeline: the only consumer of a model-written file is `ai/security_report.md` into
`report_guard.py` and the export (`zero-track-hunter.yml:6144-6199`); no probe step reads a file a model wrote.

**What the taint rules would cover that the door does not:** target-derived text steering the *deterministic* layer's
probes - a host found in a JS bundle or a response body being contacted. Today nothing routes those reads or probes
through the fence either (katana, httpx, nuclei, dalfox and the rest are binaries and cannot), so the gate is not
protecting that path; the guard that actually covers it is the scope membership re-check at point of use (step 23) and
the host-list filters, which check the authority rather than the plan. Relaxing the pre-AI gate removes a claim that
the deterministic layer is fenced, which is a claim the gate never established.

**One limit of the door's guarantee, named so nobody over-reads it.** The door can tell that a block the caller claimed
is wrapped; it cannot tell raw target text from our own instructions inside the prompt body. A phase that interpolated
file content directly instead of through `_ctx` would produce a prompt carrying that text unwrapped, with
`marks == blocks` and no refusal. All three phases use `_ctx` today, so the path is closed by convention and not by a
check. That is the thing to close if the gate is relaxed - a test that no phase heredoc reads a target file except
through the context mechanism, or a door check that refuses a prompt whose body carries a host outside a fenced block.

## What I would change, and what I would not

Not changed yet, on instruction. The shape I would land:

1. **The pre-AI gate asks whether the readers in the path wrote their reads**, not whether the run has any. Red when
   `BB_RECON_STAGE=true`, the recon step ran, and it left no `read_target` - a fenced reader that was in the path and
   wrote nothing is a defect. Green with a statement when the recon stage did not run and the AI steps are routed
   through the door, which `scripts/model_door_audit.py --check` already tests.
2. **The end-of-run gate stays** (step 81) and becomes the sequence judge it was written to be, now that the door writes
   `read_target` and `call` rows the gate can read the wrapped/plan-named shape out of.
3. **The missing check from section 3** gets added, so the door's guarantee is enforced rather than assumed.

The migration of the recon layer onto `fence_http.py` is a separate question and should not be a precondition for a
model call: it would buy taint tracking for reads the binaries perform, and it would not change what a model sees.

## Landed, 2026-12-17

All three changes in "What I would change" are in the tree:

1. `scripts/data_fence_gate.py --pre-ai` asks whether the readers in the path wrote their reads and whether the model
   steps are routed through the door. Red when `BB_RECON_STAGE=true`, the recon step did not skip, and it left no
   `read_target`; red when `model_door_audit --check` is not green, or was not run, or found no model step at all.
   Green carries the statement of what was checked.
2. The end-of-run gate at step 81 is unchanged: it is the sequence judge, and it now has the door's `read_target` and
   `call` rows to read the wrapped/plan-named shape out of. `tests/test_model_call.py` pins that shape.
3. `model_call.find_unfenced_target_text` refuses a prompt whose target-derived content is outside a claimed block,
   by artifact provenance and by the marks of a response body. Its docstring says what it does not catch.

The recon migration is on the backlog in `docs/BACKLOG.md` with the sentence that it would buy taint tracking for the
binaries' reads and would not change what a model sees.

## The run's counts, each naming what it counts

Written 2026-12-17 16:41 EET, after the figures were repeated once without their instrument. The counts below come
from the artifact's own files; the endpoints and parameters figures were read off the artifact at 16:13:15 by the
lane holding it, by counting lines in the two files named.

- **27,902** is the count of lines in `urls/all.txt`.
- **2,300** is the count of records in `meta/endpoints.jsonl` (schema `bugbountyci.endpoint.v1`), which
  `scripts/write_pipeline_exports.py:948` writes from the parameter-intelligence store.
- **3,230** is the count of records in `meta/parameters.jsonl` (schema `bugbountyci.parameter.v1`), written by the
  same step from the same store - the distinct-parameter figure.

Both files' schemas are pinned in `scripts/validate_pipeline_exports.py:18-19`, so a reader can go from either number
to its producer in one step instead of searching the tree for digits.
- **846** is the count of unique query-bearing URL lines in `urls/params.txt`, which `scripts/url_collection.sh:434`
  writes as `grep -E '=' urls/all.txt | sort -u`. It counts URLs, not parameters.
- **146,955** is the count of query-bearing URL lines in `urls/priority_params.txt`, which
  `scripts/url_priority_filter.py:210` writes from all.txt plus wayback, gau, waymore, katana, html_extract, otx and
  urlscan. It counts URLs across eight sources, which is why it is larger than the 846 that look at all.txt alone.

Two of these are parameter-shaped and only one of them counts parameters. A number that does not name what it counts
in the same sentence will be read as something else, and was.

## One instrument that went red without a measurement

Step 82, "Context budget", also failed on this run - on a run where no model call could have happened, because the
fence gate at step 62 stopped it ten steps earlier. A gate that goes green without checking and an instrument that
goes red without a measurement are the same defect pointing opposite ways: both make the run's verdict unreadable.
Not fixed here; named so the next pass finds it by name.

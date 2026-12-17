# The model door, 2026-12-17: one place a prompt reaches a model, and what it refuses

The AI phases each carried their own provider list and called it with `urllib` from inside their own heredoc. A gate
placed at a step number cannot see that call, so moving the fence to a better step number only moves the blind spot.
This is the alternative: `scripts/model_call.py`, the one function a prompt carrying target text goes through, which
asks the fence before the prompt leaves.

## What the instrument found

`python3 scripts/model_door_audit.py --workflow .github/workflows/zero-track-hunter.yml`

| | |
| --- | --- |
| steps that call a model at all | 3 |
| steps through the door | 1 (`s_ai_agent_phase_1_target_intelligence`) |
| steps still carrying their own provider hosts | 2 (`s_ai_agent_phase_6_chain_analysis` line 5263, `s_ai_final_security_report` line 5428) |
| provider entries removed from phase 1 | 11 |
| provider entries still in the workflow | 22 |

The "6 AI Agent phases" the workflow's own warning at line 723 talks about is wrong: phases 2-5 (payload injection,
XXE, GraphQL, IDOR) make no model call at all. They probe the target with `urllib` and write files. Only three steps
talk to a provider, and the count above is the audit's, not a reading of the step names.

## What the door does with a real prompt

Measured on the artifact of run 49923903214 (`/tmp/art15/results/49923903214-65`), with phase 1's own file list and
caps. Instrument: `model_call.inline_contexts` + `model_call.call(..., dry_run=True)`, driven from a script whose
output is quoted here.

| | |
| --- | --- |
| files phase 1 reads | 16 of 16 present |
| target text entering the prompt | 11,434 bytes |
| prompt after wrapping | 14,252 bytes (2,818 bytes, 19.7%, is boundary) |
| wrapped blocks | 16 |
| `strict`, provider plan-named | **refused**, `tainted_send`, recorded as a finding candidate |
| `wrapped`, provider plan-named | would send to `api.groq.com` |
| `wrapped`, provider not in the plan | **refused**, `tainted_send`, recorded as a finding candidate |

## The defect this measurement found

The first run of the measurement sent in `strict` mode. `inline_contexts` wraps text through its own `Fence`, and the
`Fence` inside `call` was a second, clean instance, so the door saw an untainted turn and allowed a prompt carrying 16
blocks of target text. Fixed in `scripts/model_call.py` (`call` taints itself when the prompt carries blocks, whoever
wrapped them), pinned by `tests/test_model_call.py::test_a_prewrapped_prompt_is_tainted_so_strict_mode_refuses_it`.

The same measurement caught the other direction: a caller that claims blocks its prompt does not carry is refused
(`unwrapped_prompt`) rather than sent. `scripts/model_call.py`, the `marks != blocks` check.

## The decision this leaves open

`send_data` while tainted is refused by the fence (`data_fence.py` `RESTRICTED`). A model call carrying target text is
`send_data` while tainted. So the fence's rule and the AI phases' purpose contradict each other, and the phases were
outside the fence because wiring them in as-is turns every run red.

Two readings, and the door implements both so neither can drift:

- **strict** (the default): no prompt carrying target text leaves. Phase 1 composes it, is refused, records the
  refusal, and writes an empty attack plan. A run in this mode analyses no target content, and says so in
  `meta/phases/ai_target_intel.json` (`door_mode=strict`, `providers=none`).
- **wrapped**: one shape is permitted, and only one - every block wrapped by `data_fence.wrap`, the provider named in
  the run's plan, recorded as `send_data` with `wrapped: true, plan_named: true`.
  `scripts/data_fence_gate.py` accepts exactly that and still fails spend, scope change, widening, and any send that
  is not both wrapped and plan-named.

Switching is `BBCI_MODEL_DOOR_MODE=wrapped`. It is a rule change, so it is the owner's to make, not this lane's.

The plan a run uses is `scope.txt` (the programme's derived scope) plus `scripts/model_providers.txt` (the provider
hosts this pipeline may talk to, in review, one per line). The gate proves the shape of a send and that its host was
named; it cannot prove the plan itself was honest, and this file says so rather than implying otherwise.

## Still open, with the hazard named

The two remaining direct callers are not a copy-paste job. Both compute an emptiness test over the raw values
(`has=any(v.strip() not in empty_markers ...)` in the report step, the "no findings to chain-analyze" branch in phase
6) before the prompt is built. Handing them placeholders instead of raw text makes those tests read `<<<CTX3>>>` and
always say "there is something to report". Routing them needs the raw bodies kept beside the wrapped ones. Until then
`scripts/model_door_audit.py --check` is red, and
`tests/test_model_door_is_the_only_transport.py` names both steps so a new one cannot appear unnoticed.

## The other two, routed, and the emptiness test that had to keep working

`scripts/model_door_audit.py --workflow .github/workflows/zero-track-hunter.yml` after the routing:

| | |
| --- | --- |
| steps that call a model | 3 |
| through the door | 3 |
| still carrying their own provider hosts | 0 |
| provider entries left in the workflow | 0 |
| `--check` | exit 0 |

The routing hazard was the one worth writing down: both steps decide whether a run has anything to report before
they build a prompt, and once their file reads return placeholders that decision reads `<<<CTX3>>>` - non-empty, so
every run would claim findings. The shape that fixes it:

- `_ctx(name, body, request)` stores the body in `RAW[name]` and returns the placeholder. The prompt carries the
  placeholder, which `inline_contexts` replaces with a fenced block.
- `scripts/report_content_gate.py` owns the decision. It reads the raw bodies, and it raises
  `PlaceholderInEmptinessTest` when it is handed a placeholder instead of answering about it, so the mistake is a
  loud failure in the run rather than a confident wrong answer.
- `tests/test_report_content_gate.py` pins both sides: the gate refuses a placeholder, and no step in the workflow
  computes emptiness itself (`has=any(` appears nowhere) or hands the gate anything but `RAW.get(...)`.

Measured on the cancelled run 50032674405's own artifact (`/downloads/run50032674405/results/50032674405-69`), which
the phase-failure gate produced before the cancel:

| | |
| --- | --- |
| the report step's seven sources | 1 present of 7 |
| bytes across all seven | 0 |
| `has_findings` | False |

That is "nothing looked at", not "nothing found": the run was cancelled during step 21 of 92, before nuclei, cors or
the sensitive-file probe ran at all. The emptiness test cannot tell those apart on its own - the run's own step list
can, and this file states it rather than letting a zero stand on its own.

## The mode

`BBCI_MODEL_DOOR_MODE` is `wrapped` in the workflow's env, declared as a `workflow_dispatch` and `workflow_call` input
so it is reachable rather than hidden. It went on only after `--check` went green: a run with one phase behind the door
and two in front of it is worse than a run with a known hole, because the audit says "one of three" and a reader who
does not check reads the fence as covering all of it.

## Defect 25, found while routing

`harness = rf(".github/ai-harness/methodology.md", 4000)` in phase 6 joined the path onto the results directory, and
`.github/ai-harness/` does not exist in the repository at all. So phase 6's prompt has opened with an empty string for
its whole life, and nothing said so. `_repo_file` now reads it from the checkout, never through the results directory,
and prints `methodology file absent` when it is not there. The file itself is not this lane's to invent.

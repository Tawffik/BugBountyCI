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

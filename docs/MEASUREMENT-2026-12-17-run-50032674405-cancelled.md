# Run 50032674405, cancelled at step 21 of 92: which kind of nothing

Target doctolib.fr, dispatched on `879222e`, cancelled by the owner at 10:48:35Z. Instrument: the run's own artifact
(`results/50032674405-69`, artifact 17105777878, downloaded and read directly) and its job step list from the Actions
API. Every number below is read from one of those two, and the file it came from is named.

| | | from |
| --- | --- | --- |
| steps in the workflow | 92 | step list |
| last step that ran | 21, ASN/CIDR Discovery, `cancelled` in flight | step list |
| subdomains collected | 144 | `subdomains/all_subs.txt` (144 lines) and `logs/statements.log` `subdomain_enum` |
| hosts resolved | 142 | `subdomains/resolved.txt` |
| live hosts | 0 | `live/live.txt`, 0 bytes |
| URL surface | 0 | `urls/all.txt`, 0 bytes |
| findings | 0 | `logs/statements.log` `count_findings` |
| fenced reads of the target | 0 | `meta/fence-events.jsonl` absent; `logs/data_fence.log` says "nothing to judge" |
| model calls | 0 | no AI phase ran (steps 62-71 all `skipped`) |
| phase failures recorded | 1 | `logs/phase_failures.txt` |

## The kind of nothing

Not "nothing found". The run never looked: live probing is step 24 and the URL surface is step 29, both after the
cancel, so the 144 subdomains it did collect were never probed. A zero on live hosts here is a statement about the
cancel, not about doctolib.fr, and the artifact is the thing that says so - `live/live.txt` is 0 bytes because the
step that fills it was skipped, which is a different fact from a probe that returned nothing.

The model half looked at nothing at all, and the run records it: `meta/fence-events.jsonl` does not exist and the
end-of-run fence gate says `nothing to judge`. That is the condition the pre-AI gate (`s_data_fence_pre_ai`, step 61)
was built to stop on - target URLs collected, no fenced read - and the run died 40 steps before reaching it.

## The one recorded phase failure

`logs/phase_failures.txt` carries exactly one line:

    report_guard: the exported report still reads like a template (see the REFUSED lines above)

`meta/phases/report_guard.json` gives the guard's own words: `the report carries a placeholder identity or an
unexplained [UNVERIFIED] marker`. The guard is right: on a run with no findings the exported report is a template with
its identity fields unfilled, and the guard exists to refuse exactly that.

The question this leaves is not the guard's. The Phase Failure Gate (step 92) concluded `failure` on a run whose own
conclusion is `cancelled`, from that one refusal. A cancelled run reading as a broken one is the same shape as a
skipped stage reading as a pass, and it is the next thing this lane would look at. Recorded, not changed: a gate that
judges a cancelled run needs to say "cancelled" out loud, and that is a decision about what the gate is for.

## What else ran on the way out

Steps with `if: always()` still ran after the cancel, on inputs that never existed: `historical_pivot done`,
`representation_differential done`, `export_handoff done`, `redact done`, `prune size_mb=` (empty). The handoff was
exported for a run that collected 144 subdomains and probed none of them. Each of those steps reports success on
empty input, which is the class of defect this lane keeps finding: a step that says `done` without saying what it did
it to.

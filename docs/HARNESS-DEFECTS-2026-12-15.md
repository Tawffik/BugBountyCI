# Harness defects, 2026-12-15: sixteen instruments that were switched off

Written the night they were found, because the failure that has cost this project most is knowledge living in a
chat instead of the repository. Every item below is a defect in the harness's own measurement path, not in a
target. Each one made the pipeline report "nothing" about something it had actually found, and each was found
by running the pipeline rather than by reading it.

The first six were found while taking a run apart; 7 to 9 were found on the first cycle of the harness board, when a
lane had to write down what it owns and what it last produced. The count is nine because the count is nine, not because
nine is a rounder number than six.

The target throughout was doctolib.fr (YesWeHack), admitted by `authoritative_scope.yaml` after the owner named
it. The scope terms recorded for it: `rate_limit_rps 0.5` (the page publishes "Max 10 requests per second"; the
estate paces at 2 s, slower), `required_headers` carrying the literal user agent the page demands
(`... BugBounty/42 (YWH)`), the five wildcards and the named `www.`/`pro.` hosts, the page's Out of scopes list
verbatim plus 21 family members the record had not expanded, and three apex seeds with an exception each
because the pipeline dispatches on an apex and no wildcard covers its own apex.

## 1. The scope authority could not fit in the secret that carries it

**Symptom.** `provision_scope` decoded `BB_SCOPE_AUTHORITY_B64` with `base64 -d` and nothing else. The authority
is 62,230 bytes raw, 82,976 base64; GitHub refuses a secret value over 48 KB (`{"message":"Value is too large"}`).
Every run since the file grew was gated on an older, smaller authority - so a "not approved" verdict could be
about a programme the owner had approved months earlier.

**How it was measured.** `PUT /repos/.../actions/secrets/BB_SCOPE_AUTHORITY_B64` with the sealed value returned
422 "Value is too large"; the same value gzipped is 11,400 bytes, 15,200 base64, and was accepted (204).

**Fix.** The provision step tests the decoded bytes with `gzip -t` and unpacks them when they are gzip. A plain
base64 secret still decodes, because the test decides rather than a flag. The change is inside an existing step,
so no step id moved and the fault transcripts stay pinned. Commit `af7e6cbcd`. The published-scope secret hit the
same cap (42,774 bytes raw, 57,032 base64) and got the same treatment in `c274003b1`.

**What proves it fires.** No automated test covers a workflow step; the proof is the run log line
`authority secret: gzip+base64, unpacked to 78802 bytes` followed by step 7 admitting the target. A run whose
secret does not decode stops at step 6 with `::error::` naming the decode, not at step 7 with a scope refusal.

## 2. There were two scope documents, and the governed path read the one with no rows

**Symptom.** `authoritative_scope.yaml` admitted `*.doctolib.fr`; the recon stage reads `published_scope.yaml`
instead, filtered by programme, and allows a host only by a row with `in_scope: true`, `rules_read: true`, a
`source` and an `as_of`. That file had no Doctolib row at all, so 50 of 50 discovered hosts were refused
"not named in the programme's published scope", the stage exited 1, and 76 of 92 steps never ran.

**How it was measured.** `S2-hosts-*.tsv` shows all 50 rows `refused`; `COVERAGE-*.json` carries 51 refusals all
with `kind: unnamed`; and the run's own sentence is the best line written about this pipeline all night:
*"no host passed the scope check, so nothing was probed"*.

**Fix.** `published_scope.yaml` is generated from `authoritative_scope.yaml` by
`scripts/published_scope_from_authority.py` inside the provision step - one row per enabled pattern and per deny
entry, in the schema `recon_stage` parses. `--require-programme` refuses by name when the programme being worked
has no `in_scope` row, before any request. `BB_PUBLISHED_SCOPE_B64` is now a cross-check rather than a source:
the decoded copy is compared against the derived rows and the run stops if they disagree. Commit `12dce50a2`
(plus `c274003b1` for pyyaml, which the generator needs and the step did not install).

**What proves it fires.** `tests/test_published_scope_from_authority.py`: an authority with no rows is refused and
no file is written; a programme with no `in_scope` row is refused by name; a copy in another schema (`- asset:`
rows, the shape the secret actually carried: 49 rows against the repository's 6 `- host:` rows) fails `--check`.
And a fixture where the authority admits a wildcard with a deny entry inside it, asserted through `recon_stage`'s
own parser: the wildcard host is allowed, the deny inside it is refused.

**Result.** Run `49642053169`: 107 hosts discovered, 7 refused, and every one of the 7 is a real deny entry
(community, doctocommit, exceptions, fb-dev, fm, info...). The other 100 were probed.

## 3. The prober's answers could not be read

**Symptom.** Every probed host was recorded `resolved, no HTTP answer` while httpx itself had answered 20 of them
(doctolib) and 41 (tiktok). The stage then failed the run for having no live host. httpx keys its JSON by the URL
it was given, so `a.example` comes back as `https://a.example/`, and the stage looked the bare host up in that
dict and missed every row.

**How it was measured.** `S2-live-*.tsv` on two runs: 69/69 and 71/71 `resolved, no HTTP answer`, against
`COVERAGE` source rows recording httpx `status: ok, count: 20` and `41`. A prober that answered and a verdict of
"no answer" cannot both be true.

**Fix.** `_host_key()` normalises scheme, path, port and bracketed IPv6 on both sides of the lookup. When a
prober answers and matches nothing, the coverage record now says *"read this as a parser defect, not as 'no host
answered'"*, keeps the first raw row, and the source's status reads `unmatched`. Commit `3112156f7`.

**What proves it fires.** `tests/test_recon_stage.py::test_an_httpx_answer_keyed_by_url_still_counts_as_live` and
`::test_a_prober_that_matches_nothing_is_recorded_as_a_parser_defect`.

**Result.** Run `49645843257`: 64 live of 85 answers, 304 endpoints, 9 JS bundles read.

## 4. An empty archive source was allowed to erase a measured target

**Symptom.** The phase verdict treated `empty` as fatal. gau and waybackurls both returned nothing, so the recon
stage exited 1, the phase gate failed the run, and 76 steps were skipped - on a target on which it had just
found 64 live services. The pipeline reported nothing about something it had measured.

**Why that contradicts the estate's own vocabulary.** `docs/RUN_STATES.md` defines `empty` as "it ran correctly
and the target has nothing here". Failing a run on the estate's own word for a clean result is the mirror image
of the defect the word was invented to prevent.

**Fix.** `failed` still stops the run with its exit code. `empty` is recorded, counted in the phase line, and
reported as `degraded`. Commit `7a1895e34`.

**What proves it fires.** `tests/test_recon_stage.py::test_an_empty_source_degrades_the_run_without_erasing_it`
(status `degraded`, `empty_sources=2`, live surface still written) beside the unchanged
`::test_a_failing_source_is_recorded_as_failed_not_as_zero` (status `error`, exit 1, the tool's own exit code and
stderr).

## 5. The triage writer threw away the two facts the handoff gate demands

**Symptom.** The exporter refused all 296 leads of run 49587074035 with *"none named a host and none carried
evidence"*. The leads were not empty of information: 295 of the 296 carried a hostname inside their `evidence`
string, and the file each line came from is the argument to `rl()` at every call site. The writer emitted neither.

**How it was measured.** `triage/leads.jsonl` keys: `id, source, type, severity, status, confidence, evidence,
dedupe_key, never_auto_confirmed` - no `host`, no `url`, no path. Against 296 rows.

**Fix.** `rl()` returns `Line` (a `str` subclass) carrying `.source` and `.host`, so no call site changed; the row
now carries `host` and `_evidence_path` (the name the exporter pops to hash the artefact) beside `evidence_path`.
Commit `0fbf5c001`.

## 6. The exporter read the evidence sentence as if it were a path, and one bad lead cost the whole handoff

**Symptom.** `normalize_lead` set `_evidence_path` from `row.get("evidence")` - a line of tool output - so no lead
could ever produce an evidence row even when it named a real artefact. And a lead whose host was not an asset of
the run made the shared validator raise, which `main()` turns into a failed export: with no `--scope-file` every
asset is `unknown`, so one such lead lost the entire handoff.

**Fix.** An explicit path field wins, with `evidence` as a fallback for producers that put a real relative path
there; and the asset rule is applied per lead, so the rest of the run still ships and the refusal is named in
`leads-refused.jsonl`. Commit `0fbf5c001`.

**What proves 5 and 6 fire.** `tests/test_lead_to_handoff.py` plants one subzy takeover line and one CORS line: two
leads that name their hosts and their artefacts, two evidence rows hashed from the real files, both leads shipped
with an `evidence_ref`; and a third test plants a lead whose host is not an asset and gets it refused by name. A
rule that has never refused anything is not known to be on.

**The zero this explains.** Run 49645843257 recorded 304 endpoints and 0 leads. That is *nothing looked at*: the
304 endpoints were the recon stage's own S3 inventory, and the run died at step 16, so Triage (78) and Export (85)
were skipped. Had it reached them, defects 5 and 6 would have shipped nothing anyway.

## 7. A takeover could never become a lead, so the class was measured and then discarded

**Symptom.** Every takeover the pipeline fingerprinted was thrown away at the handoff, and the run still reported the
takeover stage as green. Two rules did it, and each is reasonable on its own:

- the handoff admits a lead only when its host is an asset of the run, and the asset list is built from hosts that
  answered (`live/hostname_targets.txt`). A takeover's host is expected *not* to answer, so the one class whose signal
  is non-liveness could never be an asset of the run.
- a lead ships only with evidence that is a hashed artefact, and the triage row for a takeover carries a line of subzy
  output: a host and a service fingerprint. Nothing in it says what the record points at, so nothing in it can show
  that the target is claimable.

**How it was measured.** On a planted case (`tests/test_takeover_leads.py`), a subzy `VULNERABLE` line with no record
and no claimability proof became a high-severity `Takeover Fingerprint` in `triage/leads.jsonl`, and the exporter then
refused it as "host is not an asset of this run". The fingerprint never reached a hunter. Reading the workflow says the
same for every real run: `subdomains/resolved.txt` is built with `dnsx -resp -a | awk '{print $1}'`, which throws the
CNAME target away at resolution time, so the record cannot be reconstructed later from the results directory.

**Fix.** The owner's decision of 2026-12-16, recorded in `_shared/HARNESS-BOARD.md` of `Tawffik/zero-track-harness`:
a takeover lead is admitted on the subdomain inventory rather than the live list, and its evidence is three facts - the
DNS record, what that record points at, and proof the target is claimable. `scripts/build_takeover_leads.py` builds
them, `run_triage_prioritization.py` refuses a candidate that cannot show all three and keeps it as an observed row
carrying the missing fact, and `export_agent_handoff.py` refuses the same way at the gate, so the rule holds even for a
hand-written lead. A CNAME to a dead service is a fingerprint; it is a takeover only when the target can be shown
claimable.

**What proves it fires.** `tests/test_takeover_leads.py` plants both cases: three facts present - the lead ships, with
`x.takeover` and a `dns` evidence row, on a host that is in the inventory and not in the live list; each fact missing -
the lead is refused by name, in the stage and again at the gate. `test_a_lead_on_a_host_that_is_nowhere_is_still_refused`
keeps the widening to takeovers only.

**The zero this explains, and the one it does not.** Nothing in the harness measures claimability yet, so tonight every
fingerprint is refused for that named reason and the count of takeover leads is 0. That 0 is now a sentence with a
reason attached - *nothing proved claimable* - rather than a silent zero that reads like a quiet target. The next
instrument to build is the claimability check, and the contract for its output is
`targeted/takeover_claimable.jsonl` (one row per host: `host`, `reason`, `source`, `observed_at`).

## 8. Evidence was hashed for leads the gate then refused

**Symptom.** `evidence.json` carried a hashed row for every candidate the exporter looked at, including the ones it
refused a moment later, so the bundle's evidence list named artefacts no shipped lead referred to and a reader counting
evidence rows was counting candidates.

**Fix.** The hash is appended only after a lead passes every rule, so `evidence.json` describes the leads that shipped.
Found while testing 7, because the takeover case made an orphan row visible.

## 9. Triage's `observed` rows shipped as leads

**Symptom.** Triage writes `observed` rows into the same `triage/leads.jsonl` as its leads. The exporter took every row
in that file as a lead candidate and mapped the unknown status to `new`, so a row whose whole meaning is "I saw this and
I am claiming nothing about it" counted as a lead whenever it carried a host and an artefact.

**Fix.** Rows whose status is `observed` are counted in `run_meta.x.observed_rows` and kept out of the lead count, and
the handoff's README states the number. A number a reader trusts must not include rows the stage declined to claim.

## 10. The user agent a programme asks for was never sent

**Symptom.** The workflow's top-level `env` held a browser UA and every tool that did not override it sent that. Run
49649482239's log carries one UA variable, printed 84 times, and its value is
`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ... Chrome/126.0.0.0`; the programme's own UA (`... BugBounty/42 (YWH)`)
appears **zero** times. Every request the workflow issued to doctolib.fr went out without the UA its page asks for.

**Why it outranks every funnel number.** A wasted run costs a night. A run that breaks a programme's testing rules is a
ban, and a ban is permanent. This is the one defect in this document where the harm is to the estate's standing rather
than to a measurement.

**Fix.** The value is resolved from the programme's own terms at the point the target is verified
(`python3 scripts/scope_guard.py --user-agent`), printed as `UA_SENT: <value>`, exported for the rest of the run, and a
run that cannot resolve one **refuses to start** rather than falling back to a browser string. `scripts/pipeline_lib.sh`
wraps every target-facing tool (`httpx`, `katana`, `ffuf`, `crlfuzz`, `nuclei`, `gospider`, `dalfox`, `nikto`, `wpscan`,
`hakrawler`) so the resolved value is attached at the call site without editing 200 of them, and the wrapper refuses
rather than sending a request with no UA. Third-party calls (enrichment, an LLM gateway) identify the estate as
`BugBountyCI/1.0` instead of pretending to be a browser. `subzy` has no user-agent option at all, so it is skipped and
recorded `not_configured`; `arjun` is named as unwrapped because its header flag shape is unverified and a wrong flag
fails a stage. `scripts/ua_coverage.py` audits the workflow for all of this at the start of every run and writes the
table into `meta/ua_coverage.json`.

**What proves it fires.** `tests/test_user_agent_policy.py`: the UA comes from the programme's terms; a programme that
records none refuses; a wrapped tool with no UA in the environment fails instead of sending a request; a call site that
passes its own UA does not get a second header; the committed workflow has no browser UA left; and a planted workflow
with one in `env` is refused by the audit.

## 11. The report called a work list "live hosts"

**Symptom.** Three files in a run's tree answer three different questions, and the report published the largest:
`recon/S2-live-*.tsv` (100 rows: an httpx answer matched to a scope-passing host), `live/verified.txt` (117 lines, 99
distinct hosts, counted before the scope check) and `live/live.txt` (327 lines of URLs including bare IP literals).
`report/final_report.html` said **327** and labelled it "Live hosts (httpx)". A work list is not a measurement.

**Fix.** One definition, in `scripts/pipeline_health_report.sh`: live is the recon stage's `S2-live` row count, and the
row says so. `live/live.txt` becomes its own row, "URLs httpx returned (includes IP literals; not a host count)". The
`verified.txt` fallback is used only when the recon stage left no record.

## 12. A tool's help line became a high-severity lead

**Symptom.** The workflow keeps every line of subzy output matching `VULNERABLE`, and subzy prints
`[ Yes ] Show only potentially vulnerable subdomains (--hide_fails)` in its own banner. On run 49649482239 that line
became one of the run's two `Takeover Fingerprint` leads, at high severity, beside the one real fingerprint
(`metrics.doctolib.fr [ Cargo Collective ]`).

**Fix.** `scripts/build_takeover_leads.py` requires the bracketed `[ VULNERABLE ] - host [ service ]` form and drops a
line with no host at all. The file may stay noisy; the count may not.

## 13. A control went red for the wrong reason and stayed red

**Symptom.** The lab positive control asserts that the health artefact still splits `not_configured` by cause, by
grepping the workflow for `not_configured by cause: tooling`. Commit 923fcb7 moved that line into
`scripts/pipeline_health_report.sh`, because a step over 21,000 characters is not a workflow. The assertion kept reading
the file it had moved out of, so the control has been failing on every push since: runs 49681594142 and 49682257074 both
died on "the health artefact no longer names the cause of a not_configured phase" while the line sat in the script.

**Why it matters more than a red test.** A control that fails for a reason unrelated to what it checks teaches everyone
to ignore its red, and this project's whole problem tonight has been failures that were invisible or misread.

**Fix.** The assertion names the script. `tests/test_controls_grep_something_real.py` resolves every static
`grep -q '<literal>' <path>` in every workflow and requires the literal to be in the file it names, with a planted case
of exactly this defect.

## 14. A stage that did not run was reported as a stage that found nothing

**Symptom.** Run 49703413629 skipped subzy on purpose, because the tool has no user-agent option and every request
carries the programme's UA. The step's own log says so: *"Subzy skip - the tool cannot send the programme's user agent;
recorded as not_configured"*. The health report printed:

```
Subzy takeover findings (2nd opinion) | empty (0 of 131 subdomains) - a real result
```

**Cause, in two layers.** The record that was supposed to say it did not run went to
`meta/phases/early_scanners/subzy.json`, and `write_phase_status` created only `meta/phases`, so the write landed in a
directory that does not exist and vanished. And the anchor that feeds the report reads the stage's *input check*, which
found a healthy input and an empty artefact, so it called the stage empty - a real result - with no way to know the
stage had been skipped for policy.

**Fix.** `write_phase_status` creates the directory the record needs. `input_guard.py not-configured` writes the row
that says a stage did not run and why, so the anchor reports `not_run` and the report repeats the reason instead of a
zero. The subzy skip uses it.

**What proves it fires.** `tests/test_a_skipped_stage_is_not_a_result.py`: an empty artefact from a stage that ran is
`empty`, the same artefact plus the not-configured row is `not_run` with its reason, the result printer repeats the
reason rather than "a real result", and a slashed phase name is written where it can be read.

## 15. An empty file and a missing file were the same fact

**Symptom.** Run 49736963090 ran with information disclosure and source maps on. Both stages ran - the disclosure stage
probed 80 paths over 340 seconds - and both wrote their files with nothing in them. The lead stage recorded all fourteen
signal sources as `absent`, so its summary read `sources_present: 0` and the run read as one that never looked at
anything. The stage's own docstring says the opposite: "`nothing looked at` and `nothing found` are different numbers and
only one of them is a result".

**Cause.** `_read_source` returns no lines for an empty file and for a missing file alike, and the loop recorded both as
`absent`.

**Fix.** The loop now asks whether the file exists: a file that was read and held nothing is `sources_empty`, a file
nobody wrote is `sources_absent`, and the summary carries both. `measure_funnel.py` reads the difference and its
`kind_of_zero` says "nothing found: the stage read 14 source(s) and 14 of them held nothing" instead of "nothing looked
at".

**What proves it fires.** `tests/test_empty_source_is_not_an_absent_source.py` plants both cases and checks the summary
and the funnel sentence for each.

## 16. A stage reported another stage's output as its own, with an empty log behind it

**Symptom.** Run 49745194096's `targeted/arjun_params.txt` held 42 lines of the form `[passive] fields` - a bare
parameter name, no host, no route, no value - and `meta/phases/arjun.json` read
`{"phase":"arjun","status":"OK","detail":"params=42"}`. Arjun's own two logs were **0 bytes each**. The 42 lines were
written by `passive_param_harvest.py`, which appended them to arjun's file whenever arjun's output was thin.

**Two defects in one file.** A parameter name with no request behind it can never become a finding, so the file was a
measurement nothing could consume. And the green tick was attributed to a tool that produced nothing, which is worse
than a missing record: a missing record invites a question, a wrong one ends it.

**Fix.** The harvest writes its own file and its own phase record: `targeted/passive_params.txt` keeps the names-only
shape the scanner feeds already read, `targeted/passive_params.jsonl` carries one row per (url, parameter) with `url`,
`host`, `route`, `param` and `source_file`, and `meta/phases/passive_params.json` says what the harvest did. It no longer
writes into arjun's file at all. Arjun's record is arjun's own line count, taken before the harvest runs, and a run in
which arjun produced nothing now records `status: empty` with the sentence "arjun ran over <input> and produced no
parameter; any [passive] names are in targeted/passive_params.txt, not here".

**What proves it fires.** `tests/test_passive_params_carry_their_asset.py`: every harvested parameter carries its host
and route; the harvest does not touch arjun's file; it writes its own phase record; and the workflow takes arjun's count
before the harvest and records `empty` rather than OK. Re-measured on the same artifact: **42 rows, 42 with a host, 42
with a route**, where before there were 42 names and no asset on any of them.

## What the funnel looked like while the defects were being removed

All counts from run artifacts (`S2-hosts`, `S2-live`, `S3-endpoints`, `COVERAGE`) and from the step logs; the
instrument for each is named.

| step | run 49635282053 | run 49642053169 | run 49645843257 |
|---|---|---|---|
| hosts discovered (subfinder, `S2-hosts`) | 50 | 107 | 107 |
| refused by the programme's deny list (`COVERAGE.refusals`, kind `excluded`) | 0 | 7 | 7 |
| refused for want of a scope row (kind `unnamed`) | 51 | 0 | 0 |
| live (httpx answer matched to a host, `S2-live`) | 0 | 0 | 64 |
| endpoints (katana, `S3-endpoints`) | 0 | 0 | 304 |
| JS bundles read (`COVERAGE.sources`, `curl (bundle)`) | 0 | 0 | 9 |
| stage verdict | `error` | `error` | `error` (empty sources) |

## Standing rules this night produced

1. A number is not a fact until it names the instrument that produced it. "64 live" means httpx answered and the
   answer matched a host that had passed the scope check.
2. An absence must say which absence it is: nothing found, or nothing looked at. `not_configured`, `broken`,
   `empty` and `absent` are four different sentences and only one of them is a result.
3. A scope decision belongs in one file. Two files that can disagree will disagree.
4. A tool that answers and a verdict of "no answer" cannot both be true; when they disagree, the parser is wrong
   until proven otherwise.
5. A class whose signal is absence cannot be admitted by a liveness check. Ask what the finding *is* before choosing the
   gate that admits it.

## 17. The fault-transcript harness cannot regenerate a green control, so no workflow change can move the pin

**Symptom.** Adding a step to the workflow changes the step-id list, and the six recorded fault transcripts pin that
list by sha. Regenerating them is the documented route (`tests/fault_injection/fault_inject.py`), and in a clean
checkout it cannot produce the control transcript the replay test requires: `test_a_green_transcript_exists` fails.

**Measured 2026-12-16**, in this checkout, twice: once with the new step and once with the workflow exactly as origin
has it, so the step is not the cause. Both runs record `control` with `expected_gate_exit: 1` and
`"pipeline health verdict: 🔴 BROKEN — critical stage failure"`, because the harness's `s_access_control_intelligence_v1`
step ends without writing `meta/phases/access_control.json`.

Two further blockers were found and fixed on the way, both real:
- the harness read `scope/authoritative_scope.yaml` out of the checkout, so regeneration needed the private scope
  repository (FileNotFoundError in a clean clone, and a red control when the real authority was present because the
  harness's seeded hosts are not a programme's hosts). It now seeds `tests/fault_injection/fixtures/authoritative_scope.yaml`.
- the harness never set `BB_SCOPE_DATA`, so the scope step in the sandbox read nothing and every transcript recorded
  "scope filter kept 0 of N" instead of the fault it was written for. It sets it now.

**Consequence.** The GraphQL inventory stage (`scripts/graphql_inventory.py`, committed at 0e55eb5 with its tests and
two corpora) is written and green, and it is NOT wired into the workflow, because wiring it would leave the six
transcripts red with no way to regenerate them. The step body is ready; the blocker is the harness, not the stage.

**Fix.** Make the harness's control case green in a clean checkout: stub or seed whatever
`s_access_control_intelligence_v1` needs so its phase record is written, then regenerate all six transcripts and land
the step in the same commit. Until then the pin cannot move and that is the honest state.

### 17b. The root cause, found on the second pass: a stage with no step outcome is read as having run

`scripts/stage_io.py`'s `_stage_ran()` returns True for anything whose status is not in `NOT_RUN_STATUSES`, and the
status for a stage whose step has no entry in the steps context falls back to "ok". In a real run the gate gets the
full steps context, so this never shows; in the fault harness only the one step under test is in the context, so every
other stage is judged to have run and the gate demands outputs a two-step harness never produces:

    stage_io: s_subdomain_enumeration declares subdomains/amass.txt as an output; the file is absent at the end of the
    run (stage status: ok)

That is why the control transcript records BROKEN and the pin cannot move. The fix belongs in `stage_io.py`: a stage
with no step outcome and no phase record is not run, not ok. It is not made here because it changes a gate that every
lane's run depends on, and a gate loosened at the end of a cycle without its own test is how a gate stops meaning
anything. It needs a test with two cases - a stage absent from the steps context with no phase record is not run, and
a stage present with outcome success and a missing declared output is still a failure.

Also changed here: `seed_surface` in the fault harness wrote `status: ok` for the phases it seeds, which is a claim
that a stage ran when the harness only seeded a file. It writes `not_run` with the sentence saying what happened.

## 18. A scope-refused run left no trace, so downstream it read as a run that found nothing

**Symptom.** The upload step carried `if: always() && steps.s_verify_target_is_in_authorized_scope.outcome ==
'success'`, and so did the handoff export that writes `REFUSED.md`. A run refused by the scope check therefore uploaded
no artifact and exported no handoff: the only record of it was the job log, which no lane reads.

**Measured 2026-12-17** by reading the workflow at 0791b8d: the condition appears on five steps, including
`s_upload_results_artifact` and `s_export_agent_handoff`. Run 49734662723 on 2026-12-16 is the shape it produces - a
refused scope, `assets=0 leads=0 refused=0`, and nothing in the artifact set to say the run had been refused rather
than having found nothing.

**Why it matters.** "Nothing found" and "never looked" are the two facts this whole lane exists to keep apart, and this
made them the same fact downstream. A lane reading the artifact list saw no artifact for a refused run and could not
tell that from a run whose artifact had expired.

**Fix, in this commit.** A step of its own, `s_refusal_record`, runs when the scope step did not succeed and writes
`agent-handoff/<target>/scope-verdict.json` (`verdict: refused`, `authorised: false`, the scope step's own sentence)
and `REFUSED.md`. The upload step now runs `always()`, so a refused run uploads that record and a normal run uploads its
results. Step count 89 -> 90; the fault transcripts pin the id list and were regenerated in the same commit, with the
control still green and the five fault cases still red on their own faults.

## Fix batch 1 (2026-12-17): defects 1-3, the late-fed scanners

dalfox `--skip-headless`, corsy fed on stdin, crlfuzz's millisecond exit read as `error`. The four states and
`findings` are now decided in one place, `scripts/late_scanner_states.py:classify()`, and the record carries the tool's
own sentence. Measured in `docs/MEASUREMENT-2026-12-17-scanner-batch.md`. Defects open: 18 -> 15.

## 19. The endpoint inventory named the tool, not the run, and called hosts endpoints

**Symptom.** `recon/S3-endpoints-2026-12-16.tsv` of run 49923903214 held 138 rows, every reader counted 138 as
"endpoints", and the row carried only the tool's name as provenance.

**Measured 2026-12-17** (`docs/MEASUREMENT-2026-12-17-endpoint-inventory.md`): 105 rows name a path, 33 are a bare host
root, 44 name a host the run's own probe file never mentions, and of the 106 rows labelled `katana` only 3 appear in
`urls/katana.txt` - because two different katana invocations feed this pipeline and both wrote the same word.

**Why it matters.** "Endpoints: 138" read as 138 paths someone could ask for. It was 105 paths, 33 hosts, and 44 rows
about hosts nobody probed. A host that answered is not an endpoint, and a host nobody probed is not a host that had
nothing - the same distinction the rest of this lane exists to keep.

**Fix.** `invocation`, `host_status` and `endpoint_kind` columns; `measure_funnel.endpoint_split()` counts paths, host
roots and never-probed hosts apart and says which is which in the definition.

## 20. Nikto's findings were in the artifact and in no rule, and its hosts were in no probe file

**Symptom.** `nuclei/nikto_findings.txt` of run 49923903214 held 8 lines naming 4 hosts. The lead stage read 14 other
sources, so the ledger carried nothing about these 8 and could not tell a source nobody read from one that found
nothing. The 4 hosts appear in neither `recon/S2-live-2026-12-16.tsv` nor the endpoint inventory.

**Measured 2026-12-17** (`docs/MEASUREMENT-2026-12-17-nikto-ledger.md`): ledger rows from nikto 0 -> 8 (all
`observed_only`, each naming its host), leads 0 -> 0, refused 124 -> 132, and the step's own phase record now states
`in_recon_probe=0/4`.

**Fix.** A `Rule` for the file with bucket `observed` and a variant that classifies its lines; the nikto step states
which list it used and how much of it the recon probe file covers.

## 21. The record of a refused run could be written as unparseable JSON

**Symptom.** The refusal step built `agent-handoff/<target>/scope-verdict.json` with `printf`, pasting the scope
phase's `detail` into the `reason` field raw. A detail carrying a double quote writes a file no reader can parse, and
that file is the only trace a refused run leaves - the record whose entire purpose is to be readable after the run.

**How it was found.** By walking the 90 stages for evidence of working
(`docs/STAGE-EVIDENCE-2026-12-17.md`). The refusal record is the one `no-gate` stage that writes files, so it got read.

**Fix.** `scripts/write_refusal_record.py` builds the JSON with `json.dumps` and the markdown beside it, and says out
loud when the phase record is missing instead of leaving the reason blank. The step calls it.
`tests/test_write_refusal_record.py` holds a detail with quotes, a newline, an em dash and a backslash, and a missing
phase file.

## 22. The engines' 31 leads were all artifacts, and none of them reached the ledger

**Symptom.** On run 49923903214 `detection/engine_results.json` held 2 access-control LEADs and 29 ssrf LEADs. The lead
stage read 15 files and none of them was this one, so the ledger reported 0 leads with no reason for any of the 31.

**Measured 2026-12-17** (`docs/MEASUREMENT-2026-12-17-engine-leads.md`): the 2 access-control leads compared 400
against 403 - two rejections; 28 of the 29 ssrf leads compared a 403 with a 429 - a rate limit; the last 2 were
unstable across replay and said so in their own reason. Real candidates among the 31: 0. The ledger now carries all
170 engine rows, 0 as leads, each refusal naming its class and reason.

**Fix, in the lead stage.** `scripts/export_engine_signals.py` writes `detection/engine_signals.jsonl` from the
engine's own evidence, carrying both statuses whichever shape the engine used; a rule in the lead stage classifies
from those statuses and the replay result, not from the engine's label, and every class carries its falsifier.

**Still open, and recorded as the next fix.** `pipeline/detection/` should not classify a 429 differential or a
rejection-vs-rejection as LEAD. The lead stage is now a filter in front of a wrong promotion rule, which is the wrong
place to hold it.

## 23. The model door sent a prompt carrying target text while in strict mode (found by measuring it)

**Symptom.** `scripts/model_call.py` in `strict` mode is supposed to refuse any prompt carrying target text. Measured
on the artifact of run 49923903214, it sent one: 16 wrapped blocks, 11,434 bytes of target text, 14,252 bytes of
prompt. The blocks had been wrapped by `inline_contexts` through its own `Fence`, and `call` built a second, clean
`Fence`, so the door saw an untainted turn.

**How it was found.** By running the door against a real artifact instead of a fixture. Every unit test passed: they
all let the door compose the contexts itself, which is the path where the fence is tainted. The path the workflow
uses, a caller that wraps first, was the one path the tests did not cover.

**Fix.** `call` taints itself when the prompt carries blocks, whoever wrapped them
(`tests/test_model_call.py::test_a_prewrapped_prompt_is_tainted_so_strict_mode_refuses_it`, and the two cases beside
it for the plan-named and not-plan-named provider). A caller that claims blocks its prompt does not carry is refused
with `unwrapped_prompt` rather than sent.

## 24. Regenerating the stage-evidence doc deleted the paragraph that recorded its own history

**Symptom.** `scripts/stage_evidence.py --md` overwrote the whole file. The hand-written preamble in
`docs/STAGE-EVIDENCE-2026-12-17.md` - the paragraph recording the two wrong counts this instrument produced before it
was right - was gone after a regeneration, and the heading read `# Stage evidence, unstated`.

**How it was found.** In the diff of the file against the previous commit, while preparing an unrelated change.

**Fix.** The writer keeps everything above the generated heading, and keeps a whole file that has no generated heading
in it (`tests/test_stage_evidence_keeps_its_preamble.py`). The preamble is restored, and the counts it used to state
now live in the table the generator owns.

## 25. Phase 6's methodology file has never existed, and the prompt said nothing

**Symptom.** `harness = rf(".github/ai-harness/methodology.md", 4000)` in the chain-analysis step, where `rf` opens
`os.path.join(rd, path)`. The path was therefore `results/<timestamp>/.github/ai-harness/methodology.md`, and
`.github/ai-harness/` does not exist in this repository. The exception path returned `""`, so every chain-analysis
prompt has begun with an empty line where its methodology was supposed to be.

**How it was found.** Reading the step to route it through the model door, then checking whether the file it names
exists anywhere in the tree.

**Fix.** `_repo_file` reads a file this repo owns from the checkout rather than through the results directory, and
prints `methodology file absent: <path>` when it is missing, so the absence reaches the run's log instead of an empty
string reaching the prompt. The methodology itself is not this lane's to write.

## 26. The phase failure gate called a cancelled run a failure

**Symptom.** Run 50032674405 was cancelled at step 21 of 92 and its own conclusion is `cancelled`. Its Phase Failure
Gate (step 92) concluded `failure`. Three separate things fed that verdict: the 71 steps the run never reached arrived
as `outcome=skipped` and were counted as absences, the health report the run never wrote counted as "check 4 had no
subject", and the one real refusal (`report_guard`, about a report that was never filled in) counted as a phase
failure. A cancelled run reading as a broken one is the same shape as a skipped stage reading as a pass.

**How it was found.** By reading the cancelled run's artifact for `docs/MEASUREMENT-2026-12-17-run-50032674405-cancelled.md`
and asking what the gate's own `failure` meant.

**Fix.** `scripts/run_outcome.py` holds the four words the gate and the collector now share: `pass`, `failure`,
`never_ran`, `cancelled`. `phase_gate.py` splits step states with it, stops asking a cancelled run for a health report
it never wrote, and reports `verdict=cancelled` with the steps it never reached and the failures observed before the
stop, written to `meta/run_outcome.json`. Everything else keeps `failure`, and
`tests/test_run_outcome.py::test_the_same_failures_in_a_run_that_finished_are_a_failure` is the failing twin: the
identical failure log without the cancel still fails the run.

## 27. The concurrency rig asserted a property of the scheduler and called it a primitive

**Symptom.** CI Tests failed on `3ef93d5` at
`tests/test_primitives_discriminate.py::test_the_hardened_twins_refuse_for_the_reason_the_primitive_is_about`:
`assert 7 == 8`, on `conc["vulnerable"]["accepted"] == conc["vulnerable"]["sent"]`. The vulnerable twin's handler reads
the slot, sleeps 50ms, then writes it, so all eight racers should see it free - but a thread that arrives more than
50ms late sees the slot already taken and gets a 409, which is correct behaviour for the bug being demonstrated.

**How it was found.** By CI on a loaded runner, not locally: twelve consecutive local runs passed. The rig was
measuring the machine, and the machine was faster locally than in CI.

**Fix.** The assertion is about the primitive now: the vulnerable twin accepts more than one claim, and the hardened
twin accepts exactly one. How many of the eight win is not the claim. Two more things came out of it:
- a transport failure in the racer is recorded as `error`, never as a non-acceptance, because "the connection was
  refused" and "the server answered 409" are different answers and only one of them is about the primitive;
- `_serve` sets `request_queue_size = 64`, because eight simultaneous connections against the default listen backlog
  of five is a refused connection, and a refused connection used to vanish from the results entirely.

## 28. Six `if: always()` steps reported `done` on inputs that never existed

**Symptom.** On run 50032674405 (cancelled at step 21 of 92) `logs/statements.log` records `historical_pivot done`,
`representation_differential done`, `redact done`, `prune size_mb=` (empty), `artifact_preflight done` and
`export_handoff done`. Every one of them ran on an input that was absent or empty, said nothing about it, and reported
success - including an agent handoff exported for a run that probed none of its 144 subdomains. An artefact that looks
like work is worse than a step that says it had nothing to do.

**How it was found.** Reading the cancelled run's own statements log for
`docs/MEASUREMENT-2026-12-17-run-50032674405-cancelled.md`.

**Fix.** `scripts/require_input.py` holds one table of what each `always()` step reads, and every step that has a
shell body calls it with its own id at the top of its run block. `required` specs refuse (exit 1, a
`meta/refusals/<step>.json` record naming the path and the count, and a `logs/input-receipts.txt` line) when the input
is absent or empty; `observe` specs print and record the count and carry on. The record names the path and the number
of rows, not only the verdict: "no live hosts to export: live/live.txt, 0 rows".

An empty input has two meanings and the helper keeps them apart, because treating both as a broken run teaches
everyone to read red as noise: `no_input` (nothing was produced for this step to work on - recorded with the path and
the row count, the step carries on, and the run's verdict becomes `no_input`) and `failure` (the stage that produces
this input said it produced rows and the file does not have them). `phase_gate.py` reads `meta/refusals/*.json`, gives
the run the `no_input` verdict when that is the only notable fact, and stops counting a missing declared output
against a run whose target produced nothing. Red stays reserved for the producer that promised rows.

Coverage: 17 of the 19 steps that carried `always()` when this landed have a shell body and call the helper;
`s_save_snapshot_cache` and `s_upload_results_artifact` are `uses:` steps with no shell body, so they carry a spec and
no call, and `tests/test_require_input.py` names them rather than letting them disappear. The context budget step that
landed beside this is the twentieth `always()` step and is wired like the rest.

## 29. `bash -e` turned every `no_input` into a step failure, on the first unattended run

**Symptom.** Run 50052180422 (ifood, the first unattended run) failed at
`s_historical_404_url_pivot_offline_correla`, `s_historical_pivot_bounded_validation_hunt` and
`s_representation_differential_accept_html`. Their logs show the guard doing exactly what it was built to do -
`##[notice]no_input: no input: urls/all.txt, 0 row(s) (absent)` - and then the step ended. Five steps with an empty
input became five red steps, which is the outcome the `no_input` verdict exists to prevent.

**Cause.** The call site read `python3 scripts/require_input.py ...; _ri=$?; if ...`. GitHub runs `run:` under
`bash -e`, and `-e` aborts on a failing simple command that is not part of a condition - so the command exiting 3
ended the step before `_ri=$?` ever ran. Reproduced directly: `bash -e -c 'exit3; _ri=$?; echo reached'` prints
nothing and exits 3, while `bash -e -c '_ri=0; exit3 || _ri=$?; echo reached'` prints `reached`.

**Fix.** Every call site is `_ri=0; python3 scripts/require_input.py ... || _ri=$?; if ...`, the `||` form being the
one `-e` exempts. `tests/test_require_input.py::test_every_call_site_survives_bash_dash_e` reads every call site out of
the workflow, refuses the bare shape, and runs a `bash -e` script that exits 3 to prove the caller continues.

## 30. `ai_infra/summary.md` headed ten bot-wall responses "Live AI Endpoints"

**Symptom.** On run 49923903214 the report carried `## Live AI Endpoints` and then ten URLs. Read against the run's own
`ai_infra/endpoints.json`: five were the same 151-byte 401 on `push.doctolib.fr` and five the same 263-byte 403 on
`mta-sts.doctolib.fr`, every one with `Cloudflare Bot Management` in its tech list. Two host-level answers, no
path-level evidence, under a heading that asserted ten endpoints. `endpoints_live.txt` kept them because its filter
was `status_code in (200,401,403)`, and the summary catted that file, which carries no statuses at all.

**Fix.** `scripts/ai_infra_section.py` builds the section from `endpoints.json` with the status, the body length and
the tech per row. A row is evidence about a path only when its `(status, content_length)` is not shared with other
paths on the same host; a shared pair prints once as a host-level answer and says how many paths it stands for. The
heading is `## AI Endpoints Probed`, which asserts nothing. Measured on that artifact: the ten rows become
`mta-sts.doctolib.fr: 5 paths returned the same 403 (263 bytes, Cloudflare Bot Management)` and
`push.doctolib.fr: 5 paths returned the same 401 (151 bytes, ...)`.

**Also fixed here:** the two `jq` calls that build those lists ended `|| true`, so a filter that stopped working was
invisible - the run would say "0 endpoints" and nobody could tell that from a target with none. Both now write their
failure to `logs/ai_infra_jq.log` and a `::warning::`, and the annotated list prints the body length rather than
`title`, which no row has.

## 31. `ai_infra/endpoints_annotated.txt` is empty on a run whose filter works by hand (OPEN, cause unknown)

**Symptom.** Run 49923903214: `endpoints_annotated.txt` is 0 bytes, while `endpoints.json` holds 10 rows and the exact
`jq` from the workflow prints all ten when run against it. The file is written in exactly one place in the workflow.

**Status: open, cause unknown.** It is not a quoting bug - that was my first explanation and it is wrong, nested
quotes inside a jq interpolation are legal and the program compiles. Either the file was written before
`endpoints.json` had rows and nothing rewrote it, or something later emptied it; neither is established.
`scripts/ai_infra_section.py` removes the summary's dependency on this file, which is not the same as explaining it.

## 32. Four steps were named "AI Agent Phase" while making no model call

**Symptom.** CI went red on my own door test with seven model-calling steps where the audit reported three. The audit
had been improved by another lane to flag a step whose *name* says it is a model step while it neither calls the door
nor names a provider host (`unrouted`), and phases 2-5 - "AI Agent Phase 2: Payload Injection" and its three
siblings - were exactly that. They are urllib probes that write files; they have never called a model.

**Why it matters beyond the test.** The parent read the artefact as six AI phases and had to be told it was three. The
names were the thing doing the claiming, and a reader who stops at the step list sees six.

**Fix.** The four are now "Phase 2: Payload Injection (deterministic probes - no model call)" and so on, ids unchanged.
`tests/test_model_door_is_the_only_transport.py::test_no_step_is_named_like_a_model_step_without_going_through_the_door`
fails if a step name claims model work the step does not do. The rename broke a positive control that grepped the old
display name (`lab-positive-control.yml:77`), which is what that control is for; it now greps `id:
s_ai_agent_phase_5_idor_testing`, which does not move when a name does.

## 33. The scheduled hunt passed a programme's slug where the hunter wants a host (found here, fixed on another lane)

**Symptom.** Run 50055378509, the second unattended start and the first to get past provisioning: the dispatcher
(run 50055315900) printed `target: ifood (ifood)` and dispatched `-f target=ifood -f programme=ifood`. The hunter's
scope step refused it in twenty seconds - `##[error]Target is not a valid domain name: 'ifood'` - and 76 of the job's
98 steps were skipped behind that refusal. No request left the runner.

**Cause.** `scheduled-hunt.yml` resolved a *programme* from the estate marker and used its slug for both the
`programme` input (a slug, correct) and the `target` input (a host, so not a name it could pass through). Its first
dispatch failed the other way, with `programme` missing, and the hunter refused in 19 seconds - so the unattended
path had never started a hunt.

**Fixed on another lane, while this cycle was measuring it.** `scripts/pick_host.py` resolves the host from the
authority by a written rule - the apex when every concrete host is it or a subdomain of it, else `www.`, else fewest
labels then alphabetical, never a wildcard - and the job now checks itself out so the script is there (`6a0f875`).
The rule picks `www.ifood.com.br` for ifood: the entry carries 16 in-scope patterns, 10 excluded, and no apex.

**Withdrawn, not landed.** This cycle wrote `scripts/dispatch_target.py`, which answered differently: dispatch only
when the record names a host (`hunt_target` in the marker, a single in-scope host, or one in-scope apex) and refuse
with the host and domain counts otherwise. It was written and tested and then not committed, because the other lane's
resolution was already on `main` and two choosers is the failure this workflow's own header names. The fact it was
built on still stands and is worth keeping in view: a run seeds one `-d` target, so an unattended hunt of ifood covers
`www.ifood.com.br` and its own subdomains - one host of the programme's eighteen concrete hosts - and the artifact
says `target: www.ifood.com.br`, which is a true statement about what was hunted, not a claim about the programme.

## 34. `s_context_budget` called a stage the run never reached a failure

**Symptom.** Same run: step 82 failed with `no fence events ...: this run made no fenced model call, so there is no
context figure`, and the phase failure gate listed it beside the scope step that actually refused the run - two red
stages where one stage failed and one was never reached.

**Cause.** The step's own comment said "a run whose model steps all skipped and a run that made no calls are both
worth seeing in red", which collapses `never_ran` into `failure` - the state the vocabulary exists to keep apart, and
the same collapse run 50032674405 was fixed for at a cancel.

**Fix.** `scripts/context_budget.py` takes the steps context and answers three ways: events with calls report the
number; no events and no model-carrying step finished is `never_ran` (exit 3, green, and the file says which model
steps were skipped); no events with a model step that did finish is exit 1, because then the door was in the path and
recorded nothing. The step passes `toJSON(steps)` and treats 3 as non-fatal.
`tests/test_context_budget_never_ran.py` covers all three, including the failure case that must stay red.

## 35. The phase failure gate reported the stages behind a stop as clean

**Symptom.** The same run failed at step 7 of 98 and the gate said nothing about steps 8 to 75 - they were `skipped`,
and `stage_state` reads `skipped` as `pass` unless the run was cancelled. A reader of the gate's record could not
tell a stage that passed from a stage the run never got to.

**Fix.** `phase_gate.step_states` tracks whether the run has stopped: a step skipped after the first failure (or
after a cancel) is `never_ran`; a step skipped by its own condition *before* anything stopped is not applicable and
stays quiet, because the estate switches whole stages off on purpose and calling those never_ran would put sixty
lines on every green run. The failure verdict now also prints one line naming where the run stopped and how many
stages are behind it, and `never_reached=N` in the verdict line.
`tests/test_gate_a_stage_behind_a_stop_is_never_ran.py` pins both directions.

## 36. A refused run's final report said the scan completed

**Symptom.** Run 50055378509 was refused at its scope step and probed nothing, and its artifact's
`triage/final_report.md` read `run_state: COMPLETED_WITH_COLLECTION_GAPS - the scan completed and the collection was
incomplete`, under a target printed as `ifood`. Its next steps told the reader to open `GATE_0.md` and `EASY_WINS.md`
- surfaces from a run that never reached them. This is the artefact that looks like work, at the top of the file a
lane reads first.

**Cause.** `build_run_final_report.run_state()` derives its word from `engine_health` phase statuses and the phase
failure log. It never read the phase failure gate's own verdict, which was `failure` in `meta/run_outcome.json` on
the same disk.

**Fix.** The gate's verdict comes first: `failure` renders `FAILED` and `cancelled` renders `CANCELLED`, each naming
the first stage never reached, the count behind it, and the sentence that nothing in the artifact measures the
target; the next-steps section says to fix the stopping stage and re-dispatch, and says an empty surface is not an
empty target. A run with no gate record keeps the old sentence, so nothing that worked before changes.

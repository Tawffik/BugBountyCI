# The three seams, written down and checked

The radar, the recon stage and the analysis queue each work. What is missing between them is a shape, and the person
who assembles it. This file is the four shapes, the checker that enforces them, and what the estate's own artefacts
say when the checker is run against them. Nothing here points at a target, sends a request or contacts a programme:
every fixture is inert and the only real inputs are files already on disk.

Measured 2026-12-16 against `bounty-targets` at `aee63120b`.

## What already existed, and what this reuses rather than replaces

- `schemas/bbci_sra_handoff.v1.schema.json` and `tests/test_sra_handoff_schema.py` are the estate's one
  machine-checked contract. Its hand-rolled validator is the one used here, lifted into `scripts/check_contract.py`
  so the check runs outside pytest and needs nothing the suite does not install (pytest and pyyaml).
- `bounty-targets.hunt-plan.v1` and `bounty-targets.class-map.v1` are already named by `scripts/hunt_plan.py`. The
  plan contract below is that name written down, not a fourth name for the same artefact.
- `_knowledge/ACTION-MAP.json` holds the queue's class vocabulary. The queue contract holds the nine values the
  producer actually emits, and says where the map's eight and the code's nine disagree.
- `scripts/stage_io.py` and `docs/DATAFLOW_STAGES.md` map which stage reads and writes which path. They carry paths,
  not shapes, which is why they cannot answer whether a file's contents are what the reader needs.

No contract for these three handoffs existed anywhere in either repository. This is the first one, and it is one
checker for four artefacts rather than four checkers.

## The four artefacts

| Artefact | Producer | Consumer | Contract |
| --- | --- | --- | --- |
| recon request | the radar - **nothing produces it today** | the recon stage (`target`, `programme`, the scope record) | `schemas/zt.recon-request.v1.schema.json` |
| recon output | the recon stage (a directory) | `scripts/analyse_recon.py` | `schemas/zt.recon-output.v1.schema.json` |
| hunt queue | `scripts/analyse_recon.py` | `scripts/hunt_plan.py` | `schemas/bounty-targets.hunt-queue.v1.schema.json` |
| hunt plan | `scripts/hunt_plan.py` | the round | `schemas/bounty-targets.hunt-plan.v1.schema.json` |

Three are documents and are JSON Schemas. The recon output is a directory, so its contract is a manifest: the paths
the consumer opens, which of them a run must produce, which may be absent and what absence means, and the shape of
each file. The manifest's own fields are `must_produce`, `may_omit` and `shapes` because `required` means something
else in a JSON Schema.

## The checker

```
python3 scripts/check_contract.py --contract recon-request --path req.json --repo ../bounty-targets
python3 scripts/check_contract.py --contract recon-output  --path ../bounty-targets/programmes/doctolib/recon/extracted
python3 scripts/check_contract.py --contract hunt-queue   --path evidence/analysis-stage/doctolib-queue.jsonl \
                                  --class-map method/class-map.json
python3 scripts/check_contract.py --contract hunt-plan    --path evidence/analysis-stage/doctolib-plan-row1.json \
                                  --queue evidence/analysis-stage/doctolib-queue.jsonl
python3 scripts/check_contract.py --contract chain --request R --recon D --queue Q --plan P --repo ../bounty-targets
python3 scripts/check_contract.py --estate --bounty-targets ../bounty-targets --class-map method/class-map.json
```

Exit 0 the artefact meets the contract, 1 it does not and every refusal names the pointer, 2 it could not run. Three
checks go beyond a single document because a document alone cannot fail: a recon request's record must exist, hash to
the sha256 it names, and cover the host it points at; a plan's citation must be a row the queue contains; a queue must
belong to the programme the request names.

`--estate` runs the same checks over every real artefact the two checkouts hold.

## The fixtures, and what they prove

`tests/fixtures/contracts/` holds one inert fixture per stage, good and bad, plus a request that is well shaped and
names a host its record does not cover. The host is under the RFC 2606 `.invalid` TLD and the programme is invented.
`tests/test_stage_contracts.py` pins both directions for each stage - a checker that refused everything would pass a
one-sided test - and pins that the chain breaks at the link that was broken.

## What the estate's real artefacts say

### The first seam has no producer, and the records cannot stand in for one

`--estate` builds the request a producer would have to write from each of the 52 programme records:

- **38** name more than one concrete host, so the target is a choice the record does not make. doctolib names six
  concrete hosts on three TLDs; the queue on disk is doctolib.fr's, and picking the first concrete host in the record
  gives `apps.apple.com`, a listing that no recon run can be pointed at.
- **6** name exactly one concrete host.
- **8** name none: `*.airwallex.com` and `*.classdojo.com` are wildcard-only, and firo, gitlab, lido-lend, litellm,
  riot-games and temu-2fa name no in-scope host at all.
- **3** cannot supply an authorisation reference at all: hookdeck and hubstaff record an email address
  (`security@…`) where the recon stage's authorisation needs the published page, and swisscom records nothing.

So the radar→recon seam fails on 11 of 52 records before any question about shape is asked, and on 38 more it needs a
person's decision. That is the handoff the user moved by hand, now measured.

### The recon output meets the contract on four of eight runs, and carries three silent holes on all of them

- doctolib, cloudinary, ably and aiven pass: every required path is present and every file meets its shape.
- capital, okx, rowi and swisscom are refused: no `triage/exposure_queue.json`. capital and rowi write the flat
  `detection__hunter_queue_preview.txt` shape instead of the subdirectories, and `analyse_recon` opens none of it.
- **`01b-inventory.json` is absent from all eight**, so the GraphQL branch - the newest thing the queue learned to
  read - has never had a producer's file on disk. The producer writes `<results>/graphql/01b-inventory.json`; the
  reader opens `<recon>/01b-inventory.json`.
- **`cloud/cloudfail.txt` yields nothing, ever.** The reader extracts `Real IP Address of <host>: <ip>`; the file is
  cloudfail's log of fetching Cloudflare's ranges. 0 of 27 lines match on doctolib, 0 of 6 on cloudinary, 0 of 36 on
  aiven, 0 of 27 on ably. `cloud/cloakquest.txt` does match (11 of 12), so the branch works for one instrument and not
  the other, silently.
- **`[LEAD]` entries are never read.** The preview carries four tags and `analyse_recon` matches three: 19 entries
  dropped on doctolib, 35 on ably, 53 on aiven, 1 on cloudinary - 108 entries in the four runs that pass.

### The queue meets the contract, and the plan cannot use most of it

All three real queue files pass: 921 rows, eleven fields each, ranks 1..N. The file-level rules hold too. What fails is
the seam after it:

- the class map holds one class, `access control`;
- 3 of doctolib's 450 rows are in it, 0 of the 441-row doctolib run and 0 of marionnaud's 30;
- so 918 of 921 rows would be refused by `hunt_plan` with "the class map has no entry for it".

The real plan (`evidence/analysis-stage/doctolib-plan-row1.json`) passes, including the join that its citation is a
row the queue contains. The chain holds end to end on doctolib's real recon output, queue and plan once the target is
set by hand to `www.doctolib.fr`; the only link with no producer is the first.

## The three reader holes this found, and the fixes

`scripts/analyse_recon.py` opened a path nobody writes and read three of the four tags its producer emits. Both were
fixed after the measurements above, with a planted case per fix in `tests/test_analyse_recon_reads.py`:

- `[LEAD]` entries are carried now, ranked below `MEDIUM_SIGNAL` (45 against 60) because the producer says why it kept
them a lead. On doctolib's real recon directory that is 19 entries, 12 rows after the variant collapse.
- a `cloud/cloudfail.txt` that yields no origin address is recorded as `NOT MEASURED` with the file and line count,
instead of producing nothing and saying nothing.
- `01b-inventory.json` is read from the root and from `graphql/`, which is where `scripts/graphql_inventory.py` writes
it, and a directory with neither is noted as a hole rather than a zero.

Measured on `programmes/doctolib/recon/extracted`: 450 rows before, 463 after - 12 `[LEAD]` rows and one cloudfail hole.

## What this still does not do

It does not write the producer. The radar's request emitter is the one link in the chain with nothing behind it, and it
is the next piece of work this names. The two committed queue files under `measurements/fixtures/` were produced by the
reader before these three fixes, so they are a snapshot of that reader: the shape contract still holds over them, and a
fresh run over the same artefacts would carry the `[LEAD]` rows as well.

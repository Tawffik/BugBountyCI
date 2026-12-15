# The lead stage: what a lead is, when it ships, and what a refusal says

The stage between an endpoint inventory and a handoff a hunt can start from. Code: `scripts/run_triage_prioritization.py`
(the rules), `scripts/inventory.py` (what the run discovered), `scripts/export_agent_handoff.py` (the handoff gate).

## Why it exists in this shape

Run 49645843257 produced 107 hosts, 64 live, 304 endpoints, 9 bundles and **0 leads**. The zero was true and
meaningless twice over: the run died before triage, and the stage never looked at the endpoint inventory at all. On
another run the exporter refused all 296 leads with "none named a host and none carried evidence", because the
writer dropped both facts the gate demanded.

Both failures look the same from outside: a number. So the stage now keeps one ledger, and every item it looks at
ends in exactly one place.

## One ledger

| where | what it holds |
|---|---|
| `triage/leads.jsonl` | leads. Each carries `host`, `evidence_path`, `evidence_line`, `evidence_sha256`, `why`, `next_action` |
| `triage/leads-refused.jsonl` | every item that is not a lead, with `reason_code`, `reason`, the source, the line number and the line |
| `triage/findings.jsonl` | the leads that need body proof before anyone reads them as a finding |
| `triage/LEADS.md` | the same leads as a page a person can read and agree with without opening the code |
| `triage/triage_summary.json` | `considered`, `leads`, `refused`, `refused_by_reason`, `capped`, `sources_absent`, the inventory |

`considered == leads + refused`, and the summary is checked against the files it describes.

## What a lead carries, and why each field is there

- **host** - which asset the line is about. Resolved against the run's inventory first, so a name in the line that
  the run never discovered cannot silently become the subject. A lead with no host is refused, because the hunt's
  first move on it would be to rediscover which asset it meant.
- **evidence_path + evidence_line** - the artefact and the line in it. A person can open the file at that line.
- **evidence_sha256** - the hash of the artefact's bytes *when the lead was written*. The handoff checks it against
  the file at export time and refuses the lead as `evidence_changed` if the bytes moved, so a lead can never
  describe a file that is no longer there.
- **why** - the sentence that separates a lead from a finding, in the class's own terms.
- **next_action** - the first move, so the next lane does not have to invent one.

## The refusal vocabulary

| code | what it means |
|---|---|
| `no_signal` | an endpoint the run inventoried, with nothing reported on it. An endpoint is a place to test, not something that was seen |
| `observed_only` | seen, and it asserts nothing checkable (a WAF fingerprint, a source map) |
| `no_host` | the line names no host, or names only something that looks like a filename |
| `duplicate` | the same class, severity and line, already in the ledger |
| `capped` | past the per-source cap, not read this run. One row per source, carrying the count |
| `noise` | a line this source carries that asserts nothing even for that source |
| `evidence_unreadable` | the artefact could not be read, so nothing can be checked against it |
| `takeover_incomplete` | a takeover fingerprint missing one of its three facts: the DNS record, what it points at, proof the target is claimable. The missing fact is named in the row |

The handoff gate has its own vocabulary, on the same rows after the same words: `no_host`, `out_of_scope`,
`not_an_asset`, `no_evidence`, `evidence_changed`. A refusal carries a `code` and a sentence, and the count beside
the lead count is built from the codes, not from the prose.

## Three decisions the stage encodes

1. **A takeover lead is admitted on the subdomain inventory, not the live-host list** (board decision, 2026-12-16),
   and only with its three facts. A subzy line is a provider's unclaimed-page signature; a CNAME to a dead service
   is a fingerprint; neither is a takeover until the pointed-at target is shown claimable. So the stage refuses a
   fingerprint by name, and the artefact it ships is the row carrying all three facts rather than the DNS capture.
   A dangling record answers nothing and that nothing is what makes it claimable. An asset list built from what
   answered made exactly this class unshippable while the takeover stage reported green. `assets[].x.state` says
   `live`, `discovered` or `endpoint`; scope is still decided by the programme's written scope.
2. **An observation is not a lead.** It is refused by name and kept with its line, so nothing is lost and nothing
   is shipped as work that was never done.
3. **A cap is not a silence.** A source read to its first N lines records the N it did not read.

## Prove it

```
python3 -m pytest tests/test_lead_stage.py tests/test_lead_to_handoff.py
python3 scripts/run_triage_prioritization.py --results-dir <run>/results/<timestamp>
```

`tests/test_lead_stage.py` plants one of each kind - a lead, a line with no host, a filename that looks like a host,
an observation, a capped source, an endpoint with no signal, an artefact that changes after the lead was written -
and asserts where each lands. `test_the_shape_of_run_49645843257` repeats it at the size of the real run: 107 hosts,
304 endpoints, 302 refused for want of a signal and 2 carried by the lines that name them.

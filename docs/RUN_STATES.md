# Run states: one word for each kind of zero

Every stage in this pipeline can end with nothing to show. Until 2026-12-15 all of
those endings printed the same digit, and the run that proved it was 49539146847
against the loopback lab: `gau 0`, `otx 0`, `js_cdx 0`, `html_extract 0`, and beside
them `ASN/CIDR 0` on a run where `PDCP_API_KEY` was empty. Five zeros, at least three
different facts, and a reader had to guess which was which.

## The four states

| state | means | may be read as a result about the target? |
|---|---|---|
| `not_configured` | the stage needs a key, a credential, a switch or a tool that is not present | no |
| `broken` | the stage ran, its input was there, and it produced nothing | no |
| `empty` | the stage ran correctly and the target has nothing here | yes, a measurement |
| `absent` | no output and no record at all: the stage never reported | no |

A positive count is printed as a count. `ok (33)` needs no word.

**The rule: a row that prints a number instead of a state is a defect in the row.**
Not "a number is bad" - a bare `0` cannot say which of the four it is, and that is
what the funnel printed 25 times on that run.

The vocabulary is not new. `ai_report` and `priority_disclosure` already wrote
`not_configured` phase records, the funnel already printed `ABSENT` for a stage that
left no file, and the phase gate already failed a run whose critical phase was
`not_configured`. `scripts/run_states.py` is where those become one list.

## How a row is decided

`scripts/run_states.py` holds one table: every funnel row, with the phase record it
writes, the artefact it leaves, and the tools and environment variables it needs.
Precedence, and why it is this order:

1. **a declared requirement that is missing** -> `not_configured`, naming the variable
   or tool. A stage missing its key cannot have measured the target, so no zero from
   it may be read as a fact about the target. This outranks everything else.
2. **the stage's own phase record**, when it says `not_configured` -> `not_configured`.
3. **the phase record says error / partial / failed / aborted / timeout** -> `broken`.
4. **a tool killed at its cap** (`logs/timeouts.tsv` says `ABORTED` for that phase)
   -> `broken`. A kill at the ceiling never reaches the phase writer, and the empty
   file it leaves looks exactly like a tool that found nothing.
5. **the phase record says `empty`** -> `empty`.
6. **the phase says `ok` and left nothing** -> `broken`. That is the shape of the
   emptied-file defect (`urls/all.txt` held 661 URLs at collection and 0 at report).
7. **a positive count** -> `ok`.
8. **no artefact and no record** -> `absent`.
9. **an artefact with nothing in it and no record of a failure** -> `empty`: the tool
   ran, wrote its output, and the target has nothing there. This is the weakest of
   the four states, and calling it `broken` would make that word useless.

The passive collectors are a special case, because their zero is the one that used to
be most ambiguous. When a passive collector comes back empty,
`scripts/passive_provider_probe.py` asks the providers themselves (bounded, one
request each) and the answer decides the state:

- a provider holds records and the collector returned none -> `broken` (the data
  exists and we did not get it)
- every provider that could answer needs a key -> `not_configured (OTX_API_KEY)`
- the providers answered and hold nothing -> `empty`
- no provider reachable -> `broken`

## Where it shows up

- **the funnel table** (`scripts/pipeline_health_report.sh`) prints the state in the
  row's own cell: `not_configured (PDCP_API_KEY)`, `broken`, `empty`, `absent`.
- **a flag per state**, naming the reason, so the cell is not the only place it lives.
- **`## Run states`** at the end of `meta/pipeline_health.md` and the step summary:

  ```
  **Run states: not_configured 10 · broken 4 · empty 10 · absent 4 · measured 9**
  ```

  That line is what tells a reader whether a clean run is clean. A funnel of zeros
  with 10 `not_configured` is not a clean target; it is a run with ten instruments
  missing.
- **`meta/run_states.json`** for anything that wants to read it.

## Converting a stage

1. If the stage needs something to exist before it can measure anything, declare it
   in `STAGES` (`tools`, `env`) and write the phase record with
   `write_phase_not_configured <rd> <phase> "<name> not present"`.
2. If the stage ran and produced nothing it should have, write
   `write_phase_broken <rd> <phase> "<what was there>"`.
3. If the stage ran correctly and the target has nothing, `write_phase_status ... empty`.
4. Never write `empty` for a stage that could not run. That is the defect this
   document exists to stop.

A phase status this module does not recognise falls through to the artefact: a file
with lines is `ok`, a file with none is `empty`, no file is `absent`.

## Checks that cannot fail

A check whose two sides come from the same producer is a mirror: it compares a
value with itself, so it goes green forever and its pass means nothing. One of
those is in this pipeline and it is worth naming here so nobody reads it as a
verified number.

- **The three subdomain counts.** `subdomains/all_subs.txt` is assembled as
  `sort -u(subdomains/resolved.txt + subdomains/permutations_resolved.txt)` with
  the ASN IPs appended (workflow, the subdomain step). "all_subs is at least
  resolved" is therefore true by construction: the same step that writes
  `resolved.txt` feeds it into `all_subs.txt`. A reader who sees the inequality
  hold has learned nothing about the target. What the report *can* catch is the
  case where the file is emptied after it was assembled - `resolved.txt` empty
  while `all_subs.txt` reports a number is flagged, and that is a real
  contradiction, not a mirror.

The test for the next one: name the two producers of the two sides. If they are
the same file, function or build step, it is a mirror.

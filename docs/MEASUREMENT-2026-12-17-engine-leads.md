# Measurement, 2026-12-17: the detection engines' 31 leads, and why none of them was a lead (defect 22)

Instrument: `scripts/export_engine_signals.py` over `detection/engine_results.json` of run 49923903214's artifact
(`/tmp/art15/results/49923903214-65`), then `scripts/run_triage_prioritization.py` over a copy of that artifact.
Reproduced by `tests/test_export_engine_signals.py` and `tests/test_triage_reads_engine_signals.py`.

| fact | count | how it was measured |
| --- | --- | --- |
| access-control-v1 candidates / evidence items | 110 / 110 | `engine_results.json` |
| of those, classified LEAD by the engine | 2 | the `classification` field |
| ssrf-v1 candidates / evidence items | 60 / 60 | same |
| of those, classified LEAD by the engine | 29 | same |
| open-redirect-v1 candidates / evidence | 30 / 0 | same |
| engine LEADs the lead stage could see, before | 0 | the ledger read 15 files, none of them `detection/engine_results.json` |
| rows in the ledger from the engines, after | 170 | `triage/leads-refused.jsonl`, source `detection/engine_signals.jsonl` |
| leads, before / after | 0 / 0 | `triage/triage_summary.json` |
| considered, before / after | 124 / 301 | same |

**The 31 leads, read on their own evidence.**

- The 2 access-control leads compared **400 against 403**. Both are rejections. The engine's own reason says "stable
  but not substantially endpoint-specific - remains LEAD".
- 27 of the 29 ssrf leads compared **403 against 429**, 1 compared 403 against 429 the other way, and 1 compared 429
  against 301. A 429 is the server saying "you are asking too fast". The difference is how fast we asked.
- The other 2 ssrf leads were unstable across replay, and their own reason said "NOT promoted".

So the honest count of real candidates among the 31 is zero, and the reasons are visible in the two statuses each row
carries. The lead stage now reads those statuses and refuses each row by name: 170 rows, 182 `observed_only` refusals
in total, 0 leads.

**Two instrument defects found on the way, both mine.** The first exporter read only access-control's status shape, so
25 ssrf rows exported with both statuses null and the rule called them candidates. And the rule treated `stable: null`
as stable. Both are fixed, and the fix is why the number went 25 -> 0 rather than 0 -> 25.

**What this leaves for the engine, not for the lead stage.** `pipeline/detection/` still classifies a rate-limit answer
and a rejection-vs-rejection difference as LEAD. The lead stage is now a filter in front of that, which is the wrong
place to hold it: the engine should not emit a lead it cannot justify. That is the next fix in this lane.

## The engine half, fixed the same day

The promotion rules that produced those 31 leads now refuse the two shapes at the source, with the real case and a
positive control beside each other in `tests/test_engine_promotion_rules.py`:

- `pipeline/detection/access_control_engine.py`: a mutation status and a blocked-baseline status that are both 4xx/5xx
  is a rejection compared with a rejection, and it is NOISE with that sentence. The positive control - a 200 with a
  4,000-byte JSON body against a 403 - still reaches LEAD, so the rule cannot pass by muting the engine.
- `pipeline/detection/ssrf_engine.py`: a comparison where either side answered 429 is skipped and counted, and the
  NOISE sentence says how many were skipped and that a rate limit is not a statement about what the server fetched.
  A 403-against-200 differential still reaches LEAD.

Suite 641 passed, 54 skipped. Defects open: 14 -> 13 (22 closed at the source, not only filtered in the lead stage).

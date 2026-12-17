# Measurement, 2026-12-17: nikto's findings now reach the ledger, and the hosts it scanned are named (defect 20)

Instrument: `scripts/run_triage_prioritization.py` run over a copy of run 49923903214's artifact
(`/tmp/art15/results/49923903214-65`), before and after the rule; plus a set-membership read of
`recon/S2-live-2026-12-16.tsv` and `recon/S3-endpoints-2026-12-16.tsv` for the hosts nikto named.
Reproduced by `tests/test_triage_reads_nikto.py`.

| fact | count | how it was measured |
| --- | --- | --- |
| lines in `nuclei/nikto_findings.txt` | 8 | data rows in the file |
| distinct hosts those lines name | 4 | the bracketed URL on each line |
| of those, present in the run's probe file | 0 | set membership against `S2-live-2026-12-16.tsv` (200 hosts) |
| of those, present in the endpoint inventory | 0 | set membership against `S3-endpoints-2026-12-16.tsv` (138 rows) |
| ledger rows from nikto, before | 0 | `triage/leads-refused.jsonl`, no row named the source |
| ledger rows from nikto, after | 8 | same file, `reason_code: observed_only`, each with its host |
| leads, before / after | 0 / 0 | `triage/triage_summary.json` |
| refused, before / after | 124 / 132 | same file; the 8 added rows are nikto's |
| rule sources holding 0 lines | 13 of 15 | `sources_empty` in `triage_summary.json` (was 13 of 14 before nikto was a source) |

**The two defects in one.**
1. `nuclei/nikto_findings.txt` was in no rule, so 8 facts sat in the artifact and the ledger said nothing about them.
   A reader could not tell a source nobody read from a source that found nothing. It is now a rule with bucket
   `observed`: every line lands as a named `observed_only` refusal with its host, and none ships as a lead. A missing
   `X-Frame-Options` header is a fact about the edge and asserts nothing a lane can validate; making it a lead would be
   tuning the rule to produce work, which is the one thing the rule must not do.
2. The 4 hosts nikto answered for appear in neither the probe file nor the inventory, so the artifact cannot say
   whether they were live, refused, or never probed. The step now states `list=<file> in_recon_probe=N/M` in its own
   phase record, which is the fact it alone can see.

Suite: 625 passed, 54 skipped (`python3 -m pytest tests/ -q`). Workflow payload repacked, `assemble_workflow.py
--check` matches.

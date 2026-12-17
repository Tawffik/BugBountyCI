# Measurement, 2026-12-17: what the endpoint inventory actually counted (defect 19)

Instrument: `scripts/measure_funnel.py:endpoint_split()` over `recon/S3-endpoints-2026-12-16.tsv` in run
49923903214's artifact `17071903313` (tree `/tmp/art15/results/49923903214-65`), cross-read against that run's
`recon/S2-live-2026-12-16.tsv` and `urls/katana.txt`. Reproduced by
`tests/test_endpoint_inventory_says_what_it_is.py`.

| fact | count | how it was measured |
| --- | --- | --- |
| inventory rows | 138 | data rows in the TSV |
| rows that name a path | 105 | `endpoint_split()["paths"]` - a URL with a path component |
| rows that are a bare host root | 33 | `endpoint_split()["host_roots"]` - `path` is empty or `/` |
| rows on a host the run's probe file never mentions | 44 | host of the row not in `S2-live-2026-12-16.tsv` (12 katana rows + 32 client-code rows) |
| rows labelled `katana` | 106 | `source` column |
| of those, present in `urls/katana.txt` | 3 | set membership against that file |

Every reader that counted "endpoints" counted 138. The number that read as "paths we can ask for" was 105, the file
also carried 33 hosts, and 44 rows named a host that was never probed - which is not the same fact as a host that
answered nothing.

**The label, corrected.** The 106 katana rows were printed by katana: this stage runs `katana -list <live hosts>` and
the URL-surface stage runs katana over the collected URL list, and both wrote the same word into `source`. So the
defect is not that katana was credited for something it did not print; it is that the row named the tool and not the
invocation, and a reader who checked `urls/katana.txt` found 103 of 106 rows missing with nothing to explain it. The
row now carries `invocation` (`katana(live-hosts)`, `curl(bundle)`, ...), `host_status` (`live`,
`probed, no live answer`, `not probed`) and `endpoint_kind` (`path`, `host root`).

**What changed.**
- `scripts/recon_stage.py` writes the three new columns, appended so the positional readers of cells 0-4 are untouched,
  and adds a coverage note naming how many rows were host roots.
- `scripts/measure_funnel.py` reports `endpoints` as path-bearing rows, with `host_roots`, `host_not_probed` and
  `rows` beside it and a definition that says so. Artifacts written before the columns existed are read by asking the
  run's own probe file.
- Tests: `tests/test_endpoint_inventory_says_what_it_is.py` (4 cases), the header assertion in
  `tests/test_recon_stage.py` and the endpoint assertion in `tests/test_measure_funnel_live.py` updated in the same
  commit, because the old assertions pinned the old shape.

Suite: 624 passed, 54 skipped (`python3 -m pytest tests/ -q`).

# Measurement, 2026-12-17: the three late-fed scanners (defects 1-3)

Instrument: `scripts/run_late_fed_scanners.sh` -> `scripts/late_scanner_states.py`, run on the
`late_fed_scanners` step of run 49923903214 (artifact `17071903313`, tree `/tmp/art15/results/49923903214-65`),
re-run against that run's own feed files in `tests/test_scanner_invocations.py` (4 cases).

| scanner | state recorded before | state recorded after | what the tool itself said |
| --- | --- | --- | --- |
| dalfox | `error` | `empty` (or `findings`) | `panic: close of closed channel` - chromedp, the headless browser |
| corsy | `refused` | `refused`, with the sentence and the feed count | ` - No valid URLs to test.` |
| crlfuzz | `empty` | `error` | banner only, exit 0 in 55 ms over a 40-URL feed |

Defects open at the start of this batch: 18. Closed by this commit: 3 (1 dalfox, 2 corsy, 3 crlfuzz). Open after: 15.

- **dalfox (1).** `--skip-headless` is now passed. The panic was the headless browser, not the scan. Cost, stated rather
  than hidden: DOM XSS coverage is traded away until the browser path is stable.
- **corsy (2).** The feed goes on stdin, not `-i`; corsy only reads `-i` when `sys.stdin.isatty()`. A missing corsy is
  `not_run`, not `empty`.
- **crlfuzz (3).** A zero exit in milliseconds over a real feed is `error`, not `empty`. The floor is a heuristic
  (`FLOOR_MS = 1000`) and it is tested; crlfuzz still has no per-tool attempt count of its own.

The four states (`not_run`, `refused`, `error`, `empty`) and `findings` are decided in one place, `classify()` in
`scripts/late_scanner_states.py`, from the exit status, the tool's own words, the feed count and the elapsed time. The
record carries `states`, `states_why`, `tool_said` and `detail` per scanner.

Suite: 620 passed, 54 skipped. Command: `python3 -m pytest tests/ -q`.

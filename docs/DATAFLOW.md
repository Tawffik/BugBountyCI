# Zero Track — Data Flow Analysis

This document explains the pipeline's file data-flow and how to regenerate the graph.

## Why this exists

The main pipeline (`zero-track-hunter.yml`) is a large single job with ~82 steps that
communicate through files under `results/<TIMESTAMP>/`. When a step writes a file nobody
reads, or reads a file nobody writes, the failure is **silent** — a phase quietly produces
nothing and the operator sees "0 findings" instead of "starved". This analyzer makes the
producer→consumer graph explicit and flags the three gap classes before they reach a run.

## Tool

`scripts/build_dataflow.py` — reads the workflow (and the helper scripts it invokes) and
emits a JSON/Markdown/DOT graph plus gap candidates.

```bash
# Human-readable report + machine graph
python3 scripts/build_dataflow.py \
  --workflow .github/workflows/zero-track-hunter.yml \
  --json-out docs/DATAFLOW_GRAPH.json \
  --md-out   docs/DATAFLOW_REPORT.md \
  --dot-out  docs/DATAFLOW_GRAPH.dot

# CI-style gate (non-zero exit if any gap candidate exists)
python3 scripts/build_dataflow.py --check

# Classifier self-test
python3 scripts/build_dataflow.py --self-check
```

## Gap classes (all are *candidates*, never auto-CONFIRMED)

| Class | Meaning | Typical cause |
|-------|---------|---------------|
| `DEAD_OUTPUT` | written by a step, never read later, not a diagnostic/artifact | stage whose output is not wired into the next stage |
| `PHANTOM_INPUT` | read by a step, never written earlier, no script produces it | step depends on a file a removed/renamed stage used to make |
| `ORDER_VIOLATION` | first read happens before first write | step ordering bug |

## How the classifier works (and its honest limits)

- **Shell lines:** a path is a *write* when a write indicator (`>`, `>>`, `-o`,
  `--output`, `tee`, `cp`/`mv` target, `touch`, …) appears in the same command segment;
  otherwise it is a *read*. `cp`/`mv` count the source as a read and only the final
  operand as the write.
- **For-loops:** simple `for VAR in a b c; do … "$RD/x/${VAR}.txt" … done` loops are
  expanded so template paths are seen as concrete reads/writes.
- **Helper scripts:** `scripts/*.py` and `pipeline/**/*.py` referenced from a step are
  scanned for `write_text` / `open(…,"w")` / `json.dump` / `csv.writer` (writes) and for
  Path joins / `os.path.join` (reads), including local dir aliases
  (`out_dir = rd / "info_disclosure"`) and glob consumers (`phases.glob("*.json")`,
  `os.path.join(rd, "meta", "phases", "*.json")`).
- **Basename reconciliation:** because helpers build paths dynamically, a produced
  basename is matched against consumed basenames across the repo — this removes the bulk
  of false positives without hiding a genuinely unwritten input.

**Known limitations (deliberately not over-engineered):** deeply dynamic path builders
(multi-hop variable assignment, list comprehensions) and `eval`/generated shell are not
fully traced; results are labelled *candidates* for human review. This is intentional and
consistent with the repo's `LEAD ≠ CONFIRMED` contract.

## Current snapshot

See [`DATAFLOW_REPORT.md`](./DATAFLOW_REPORT.md) for the latest counts and the full
candidate lists, and [`DATAFLOW_GRAPH.dot`](./DATAFLOW_GRAPH.dot) (render with
`dot -Tsvg docs/DATAFLOW_GRAPH.dot -o dataflow.svg`) for the visual graph.

## Regression guard

`tests/test_build_dataflow.py` covers the classifier (writes via redirect, pipes,
`cp`, aliases, globs, loop expansion) and gap detection on a synthetic workflow. The
suite runs in `ci-tests.yml`.

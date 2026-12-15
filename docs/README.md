# Documentation index

| Document | Description |
|----------|-------------|
| [../README.md](../README.md) | Project overview, quick start, architecture summary |
| [DOCUMENTATION.md](./DOCUMENTATION.md) | Full technical reference for the main workflow |
| [PIPELINE_MANIFEST.md](./PIPELINE_MANIFEST.md) | Step-oriented manifest of the pipeline |
| [DATAFLOW.md](./DATAFLOW.md) | Data-flow analyzer: read/write graph + gap detection |
| [DATAFLOW_REPORT.md](./DATAFLOW_REPORT.md) | Latest generated data-flow report (candidates for review) |
| [STAGE_TABLE.md](./STAGE_TABLE.md) | Every stage, its declared outputs, what was on disk at the end of a real run, its reader, its own phase record |
| [DATAFLOW_STAGES.md](./DATAFLOW_STAGES.md) | Per-stage inputs → outputs → consumer, with dead outputs, phantom inputs and order violations |
| [STAGE_IO_CONTRACT.json](./STAGE_IO_CONTRACT.json) | The declared IO of every stage — what the end-of-run gate in `phase_gate.py` checks against |
| [MODULAR_ROADMAP.md](./MODULAR_ROADMAP.md) | Reliability fixes log + modularization plan |
| [methodology.md](./methodology.md) | Chain-analysis / triage methodology notes |
| [COMPETITIVE_ANALYSIS.md](./COMPETITIVE_ANALYSIS.md) | How Zero Track compares to modern BB frameworks |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute safely |

## Supporting scripts

| File | Role |
|------|------|
| `dorking_engine.py` | Optional dorking / OSINT helper utilities |
| `build_manifest.py` | Helper for pipeline manifest generation |
| `build_dataflow.py` | Data-flow analyzer: producer→consumer graph + gap detection (`--self-check`, `--check`) |
| `stage_io.py` | Declared stage IO contract, the end-of-run gate over it (`check`), and the generated stage table + data-flow document |

## Reading order for new users

1. Root **README** (how to run)
2. **MODULAR_ROADMAP** (what was fixed and why)
3. **DOCUMENTATION** (deep dive when extending the workflow)

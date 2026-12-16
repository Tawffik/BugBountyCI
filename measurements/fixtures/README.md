# Real inputs for a lane that is writing against one

Two hunt queues, produced by `scripts/analyse_recon.py` over the artifacts of two real runs. No run writes
`hunt-queue.jsonl` itself: the queue is a stage over a finished run's directory, which is why these are here rather than
in a run's own output.

| file | run | target | rows | how it was produced |
|---|---|---|---|---|
| `2026-12-16-run-49736963090-doctolib.hunt-queue.jsonl` | 49736963090 | doctolib.fr | 441 | `python3 scripts/analyse_recon.py --recon <artifact>/results/49736963090-60 --target doctolib.fr --out <out>` |
| `2026-12-16-run-49745194096-api.marionnaud.hunt-queue.jsonl` | 49745194096 | api.marionnaud.fr | 30 | same command with `--target api.marionnaud.fr` over `results/49745194096-64` |

Artifacts: `results-49736963090-60-doctolib.fr` (id 16993394750) and `results-49745194096-64-api.marionnaud.fr`
(id 16975658475), both under the run ids above.

Every row carries `asset`, `what`, `exposes`, `why`, `class`, `instrument`, `citation`, `state`, `rank`, `score`, `kind`.
All 471 rows across the two are `actionable`: neither run produced a `NOT MEASURED` row, which is itself worth knowing
before a lane writes a branch for that state.

A caveat for whoever writes the extractors: the marionnaud queue has 30 rows for a run that found 136 endpoints and 469
parameters, because parameters are not a source `analyse_recon.py` reads yet. If the extractors are meant to work over
the parameter list, this queue is not that input - the parameter file in that run is `targeted/arjun_params.txt` (469
lines), and the queue is what the current stage makes of the run without it.

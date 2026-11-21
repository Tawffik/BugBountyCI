# Lifecycle integration — Agentic handoff

BugBountyCI produces the shared lifecycle contract consumed by
`Agentic-Bug-Hunter` and `VulnRadar`.

## Contract

Schema: `Agentic-Bug-Hunter/schemas/lifecycle.schema.json`

```text
target_profile → assets → leads → evidence → run_meta
```

## Export

At the end of every run:

```bash
python3 scripts/export_agent_handoff.py \
  --results "results/${TIMESTAMP}" \
  --target "${TARGET}" \
  --out "agent-handoff/${TARGET}" \
  --scope-file scope.txt \
  --run-url "$RUN_URL"
```

Output:

```text
agent-handoff/<target>/
  handoff.json
  target_profile.json
  assets.jsonl
  leads.jsonl
  evidence.json
  run_meta.json
  README.md
```

The workflow uploads `agent-handoff/<target>/` with the run artifact. It is
never committed and never auto-confirmed.

## Consume

```bash
# Agentic: validate, rank, ingest into the lead board
python3 bughunter/tools/handoff_ingest.py agent-handoff/<target> --ingest

# VulnRadar: convert the target profile into a normal target file
python3 scripts/import_target_profile.py \
  --profile agent-handoff/<target>/target_profile.json
```

## Rules

- A lead is `LEAD` until a human reproduces it.
- Do not copy raw customer/PII evidence into the public repositories.
- If scope is empty, fail closed; the handoff still exports but marks assets
  `unknown`.

# Repo secrets: state after the 2026-12-09 recreate

This repository was recreated from a rewritten history on 2026-12-09. GitHub never
returns a secret's value, so the new repo started with none of the credentials the old
one carried.

The inventory that goes with this file - which secrets exist, which vault entry each one
comes from, which account it belongs to, which of them validated, and which are still
absent and what that costs - is deliberately kept out of this public repository. It is
held privately with the vault records. Nothing about it is needed to read this repo, and
a public list of a repo's credentials and their homes is a map of what to go after.

If you are restoring a secret: read the private inventory, read the value from the vault,
seal it with the repo public key, and write it through the API. Do not add it to this
file.

## What the active workflows actually need

`dorking-optional.yml` reads one read-only GitHub code-search token, falling back to a
second stored token, then to the job's own `GITHUB_TOKEN`. `ci-tests.yml`,
`sengi-probe.yml` and `self-heal-zero-track.yml` read no secrets. Nothing is missing for
the repo to run.

## Known red CI, unrelated to secrets

`.github/workflows/zero-track-hunter.yml` is absent from `main`, although its payload
is in `.github/workflows/_payload/` (7 parts, ~346 KB) and
`pipeline/zero-track-hunter.restored.yml` holds a readable copy. `pipeline/README_RESTORE.md`
documents the failed restore that left it that way. Two CI steps fail because of it:

- `tests/test_workflow_phase_order.py` - FileNotFoundError on that path
- `scripts/assemble_workflow.py --check` - DRIFT, `current_bytes=0`

Fix: run `python3 scripts/assemble_workflow.py` to rebuild the file from the payload and
commit it. Pushing a workflow file needs a token with the `workflows` permission.

# Repo secrets: state after the 2026-12-09 recreate

This repository was recreated from a rewritten history on 2026-12-09. GitHub never
returns a secret's value, so the new repo started with none of the 22 the old one
carried. This file records what came back, what could not, and why, so the next lane
does not rediscover it. No values are written here.

## Restored (7)

Each was read from the vault, sealed with the repo public key and written through the
API; the secret list shows all seven.

| Secret | Source | Check |
|---|---|---|
| `BBCI_GH_TOKEN` | vault: GitHub token zero-track-harness (scoped) | live, `GET /user` 200, push on this repo. **Substitution**: the original classic PAT cannot be read back, so this is a different credential, scoped to this repo |
| `WORKFLOW_PAT` | same vault entry | same token; the workflow tries `BBCI_GH_TOKEN` first and this is the fallback |
| `GEMINI_API_KEY` | vault: Google AI Studio API key (tawfiksoleman77) | live, 200 from generativelanguage.googleapis.com |
| `GROQ_API_KEY` | vault: Groq API key (tawfiksoleman77) | live, 200 from api.groq.com |
| `OPENROUTER_API_KEY` | vault: OpenRouter API key (tawfiksoleman77) | live, 200 from openrouter.ai/api/v1/key |
| `TELEGRAM_BOT_TOKEN` | vault: Telegram bot token (Agent Lab) | live, `getMe` returns @tawfik_asas_bot |
| `EXPERIENTIAL_LABS_API_KEY` | vault: Experiential Labs API key | restored but **unvalidated**: no known endpoint to test it against |

Two of these were ambiguous and could be the wrong account's key: there are two
Google AI Studio entries (one per Gmail account) and two Groq entries. The ones used
here are the entries that list the provider API host and that validated.

## Absent: 10 credentials, no reachable copy

None of these has a vault entry, and GitHub cannot give back the old value.

| Secret | What uses it | Consequence of absence |
|---|---|---|
| `ANTHROPIC_API_KEY` | legacy Eg-hunter model routing | only the disabled pipeline |
| `CEREBRAS_API_KEY` | legacy Eg-hunter model routing | only the disabled pipeline |
| `TOKENROUTER_API_KEY` | legacy Eg-hunter model routing | only the disabled pipeline |
| `SERPAPI_KEY` | `docs/dorking_engine.py` (legacy secondary pass) | that pass is skipped |
| `URLSCAN_API_KEY` | optional enrichment in `scripts/url_collection.sh` | passive yield drops |
| `VIRUSTOTAL_API_KEY` | optional enrichment in `scripts/url_collection.sh` | passive yield drops |
| `PDCP_API_KEY` | ProjectDiscovery cloud features | free BGPView path is used instead |
| `DISCORD_WEBHOOK` | summary notifications | no Discord summary |
| `AUTH_COOKIE` | authenticated url collection | unauthenticated collection only |
| `GOOGLE_API_KEY` | Google Custom Search | unusable even if supplied: its pair `GOOGLE_CX` is also missing |

## Absent: 5 settings, not credentials

Typed into the GitHub UI by hand, not stored in any vault. Supply these only if the
feature is wanted; none is a secret.

`TARGET_DOMAIN`, `TELEGRAM_CHAT_ID`, `GOOGLE_CX`, `INTERACTSH_URL`, `TOR_BRIDGE_LINES`

## What the active workflows actually need

Only `dorking-optional.yml` reads a secret, and only as a read-only GitHub code-search
token: `BBCI_GH_TOKEN`, falling back to `WORKFLOW_PAT`, then the job's own
`GITHUB_TOKEN`. Both are in place, so nothing is missing for the repo to run.
`ci-tests.yml`, `sengi-probe.yml` and `self-heal-zero-track.yml` read no secrets.

## Known red CI, unrelated to secrets

`.github/workflows/zero-track-hunter.yml` is absent from `main`, although its payload
is in `.github/workflows/_payload/` (7 parts, ~346 KB) and
`pipeline/zero-track-hunter.restored.yml` holds a readable copy. `pipeline/README_RESTORE.md`
documents the failed restore that left it that way. Two CI steps fail because of it:

- `tests/test_workflow_phase_order.py` - FileNotFoundError on that path
- `scripts/assemble_workflow.py --check` - DRIFT, `current_bytes=0`

Fix: run `python3 scripts/assemble_workflow.py` to rebuild the file from the payload and
commit it. Pushing a workflow file needs a token with the `workflows` permission.

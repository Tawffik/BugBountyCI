# The inline AI steps: what they produced, measured, before anything is retired

Written 2026-12-16, while run 49723967861 was in flight and before any of the eight steps below was touched. The
question a retirement has to answer is not "is this old code" but "what did it produce", so every number here comes
from one run's own artifact rather than from reading the workflow.

Source: run **49703413629**, job **153106063794** (target doctolib.fr, commit c15c489, completed 2026-12-16 05:01 UTC),
artifact **16965335785**. Sizes are the artifact's own entry sizes; contents are quoted from the files.

## The eight steps, and their conclusions

| step | name | conclusion |
|---|---|---|
| 40 | AI Infrastructure Reconnaissance (Strix Methodology) | success |
| 60 | AI Agent Phase 1: Target Intelligence | success |
| 61 | AI Agent Phase 2: Payload Injection | success |
| 62 | AI Agent Phase 3: XXE Check | success |
| 63 | AI Agent Phase 4: GraphQL Attacks | success |
| 64 | AI Agent Phase 5: IDOR Testing | success |
| 68 | AI Agent Phase 6: Chain Analysis | success |
| 69 | AI Final Security Report | success |

Eight green ticks.

## What they wrote

| file | bytes | what it holds |
|---|---|---|
| `ai/security_report.md` | 285 | a host count and the sentence "No Confirmed Vulnerabilities" |
| `ai_agent/injection_findings.json` | 2 | `[]` |
| `ai_agent/graphql_findings.txt` | 20 | "No GraphQL findings" |
| `ai_agent/idor_findings.txt` | 17 | "No IDOR findings" |
| `ai_agent/xxe_findings.txt` | 16 | "No XXE findings" |
| `ai_agent/injection_findings.txt` | 0 | empty |
| `ai_agent/oob_findings.txt` | 0 | empty |
| `logs/ai_infra.log` | 0 | empty |

Roughly 350 bytes across six analysis phases and a final report, and every one of those bytes is a statement that
there was nothing to say.

## The provider record is wrong, and that is the real finding

- `logs/ai_providers.log`, 425 bytes, is a single failure: OpenRouter returned **HTTP 402**, "Insufficient credits.
  This account never purchased credits."
- `logs/ai_chain.log`, 30 bytes: "-> Groq... Chain via Groq". The fallback chain did the work.
- `meta/ai_provider_used.txt`, 27 bytes: **"OpenRouter (secondary free)"**.

The file that records which provider served the run names the provider that had just refused it. A consumer reading
that file - and there is nothing else to read - would be told the wrong provenance for every AI step in the run. This
is the green-tick-without-an-execution pattern with a wrong label on top: the tick is real, the execution fell through
to another provider, and the record of which one is stale.

## The key gate, and the decision it needs

`zero-track-hunter.yml` line 692 fails the run when none of seven provider keys is set (Anthropic, OpenRouter, Groq,
Gemini, OpenAI, Cerebras, TokenRouter, Experiential Labs). Retiring the inline steps without deciding this gate trades
a silent AI step for a red run for a reason nobody chose.

**Decision: the gate names the provider the surviving AI path actually uses, and it moves with that path.** Not "any
key", and not deleted with the steps.

Why, from this run rather than from principle: a gate that accepts any of seven keys can go green on a key nothing
uses - this run had a Groq key doing all the work while the recorded provider was an account with no credits. A gate
keyed on the whole set cannot tell "the AI ran" from "some key existed". When the inline steps go, the gate shrinks to
the provider that remains, and it is deleted only in the commit that also removes the last consumer of it - never
before, because deleting it with the steps would leave whatever replaces them unguarded, which is this defect
inverted rather than fixed.

## What the retirement must not lose

The 285-byte final report and the four "No X findings" lines are the only record that those phases ran at all on
these targets. Whatever replaces them has to say as much: a phase that found nothing is a fact worth keeping, and the
current artifact is the only place it is written down.

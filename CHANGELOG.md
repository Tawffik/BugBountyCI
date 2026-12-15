# Changelog

## 2026-12-15
- feat(pipeline): run-state vocabulary - every zero says not_configured / broken / empty / absent, the anchor check's NOT RUN and UNANCHORED render in the same words, and the run ends with the counts (scripts/run_states.py, docs/RUN_STATES.md)
- fix(pipeline): the toolchain record keeps the tool names, not `Total missing: 24`
- fix(pipeline): the seven URL collectors get a row each, with a state, and an empty one is explained by a bounded probe of the providers it reads
- fix(pipeline): gau's exit codes are kept (127 not installed, 124 killed at the cap), and a zero from it now names the provider evidence behind it
- fix(pipeline): ai_report names the provider keys that are absent; AUTH_COOKIE/AUTH_HEADER, URLSCAN/VIRUSTOTAL and DISCORD_WEBHOOK get their own rows

Newest first. These entries come from this repository's own commit history, collected on 2026-11-29 so the repo can be picked up without the original context. Add new entries at the top as work lands.

## 2026-11-21
- feat(handoff): export Agent lifecycle handoff artifact

## 2026-11-19
- ci: run actionlint for workflow correctness without shellcheck noise
- fix(ci): modernize workflows and remove self-modifying automation
- feat(detection): WAF norm-fail + Magic DNS SSRF + operator checklist

## 2026-11-12
- fix(pipeline): audit fixes for early/late scanners dataflow
- feat(pipeline): place scanners by methodology — early surface + late fed engines
- fix(ci): feed targeted scanners with ROI gates — stop burning 50m on empty

## 2026-11-11
- fix(ci): raise step timeout ceilings so phases finish budgets, not clocks
- fix(rrp): stop set -u abort on undefined ROOT_DIR/RD in triage bundle
- feat(pipeline): auth handoff + fuel completeness that changes operator outcomes

## 2026-11-10
- feat(pipeline): surface probe fuel in EASY_WINS and late archive pass
- fix(ci): stop artifact-quota and JS-deep timeouts from failing runs
- feat(pipeline): cross-stage probe fuel so disclosure engines feed each other
- fix(ci): stop uploading toolchain artifacts

## 2026-11-09
- fix(scope): auto-authorize workflow_dispatch target

## 2026-11-08
- refactor(nuclei): remove nuclei from Zero Track; fix nuclei data-flow
- docs(ledger): record data-flow analyzer addition (2026-11-08)
- feat(dataflow): add tested read/write graph analyzer + gap detection

## 2026-11-07
- fix(integration): archive in-scope yield + smart_403 blocked collect
- fix(scope): restore scope.txt for authorized measurement targets

## 2026-11-06
- feat(urls): expand wayback important-ext families (docs/office/keys)
- feat(urls): wayback important extensions → live 200/404 extract
- feat(recon): Hub-aligned surface lanes, cloud URL hints, smarter 403 pack

## 2026-11-05
- feat(exposure): P0 Nuclei-style matchers, sourceMappingURL, off-by-slash paths
- feat(exposure): cross-stage feed from recon/JS/archive into disclosure probes
- feat(exposure): prioritize live misconfig probes; improve dorking/cloud yield

## 2026-11-04
- fix(scope): fail-closed OR/SSRF/blocked_surface; prefer profile over TARGET env
- fix(tests): isolate TARGET for R2 scope filter; align SSRF OOB label test
- fix(workflows): R5 hygiene — dedupe blocked_surface, disable legacy hunters


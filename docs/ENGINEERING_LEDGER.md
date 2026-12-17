## 2026-12-13 - phase gate, CI red and green

See [docs/ENGINEERING_LEDGER_2026-12-13.md](./ENGINEERING_LEDGER_2026-12-13.md).
## 2026-11-08 — Nuclei removed from Zero Track (owner: Tawffik/VulnRadar)

Nuclei is now owned end-to-end by the **Tawffik/VulnRadar** repo (CVE-scoped
`nuclei -id <CVE>` + subdomain monitor). Zero Track no longer installs or runs it.

Removed (executable parts only):
- Tool install (`go install …/nuclei`), required-tool checks, version table entry,
  and Go-tools cache key (`v7 … nuclei3.8.0` → `v8`, to force a clean cache).
- `📦 Update Nuclei Templates` step.
- Active `nuclei -tags takeover` scan → replaced by a no-op marker step; takeover
  detection is owned by the existing **subzy** pass in Extended Recon.
- SARIF upload steps (`github/codeql-action/upload-sarif`) + the now-unused
  `security-events: write` permission.

Data-flow fix (nuclei phantom/order bug):
- `nuclei/findings_exposure.jsonl`, `nuclei/takeover.jsonl`, `nuclei/nikto_findings.txt`
  are now created as skeletons in "Create Results Directory" so downstream readers
  (Diff, Hunter Queue, health report) never hit a missing-file path.
- The bulk `☢️ Nuclei Vulnerability Scan` NOT_RUN stub is **kept** (as the marker of
  the external ownership boundary), as is `scripts/nuclei_track_summary.py` (it emits
  `NOT_RUN` correctly).

Also removed: legacy disabled workflow `.github/workflows/_legacy_disabled/01.yml.disabled`
— the only place with the "scan all targets in targets-bb.txt" list option. Zero Track
has always taken a direct `target` domain; this removes the confusing txt-list path.

Offline suite: **453 passed**. Data-flow analyzer: `phantom=27`, `order=6` (the nuclei
SARIF phantom is gone; remaining entries are the pre-existing advisory set).

---

## 2026-11-08 — Data-flow analyzer (read/write graph + gap detection)

New tooling (additive; workflow untouched):
- `scripts/build_dataflow.py` — builds the producer→consumer graph from the
  workflow **and** the helper scripts it invokes (`scripts/` + `pipeline/`).
  Flags three gap classes as *candidates* (never auto-CONFIRMED):
  DEAD_OUTPUT, PHANTOM_INPUT, ORDER_VIOLATION. Emits JSON/MD/DOT (+ `--check`).
- Classifier handles shell redirects/tee/`cp`/`mv`, simple `for VAR in …` template
  expansion, Path joins, `os.path.join`, local dir aliases, glob consumers
  (`phases.glob`, `os.path.join(...,"*.json")`), and inline python heredocs.
- Basename reconciliation removes dynamic-path false positives without hiding a
  genuinely unwritten input.
- `tests/test_build_dataflow.py` (11 offline tests); `docs/DATAFLOW.md` +
  generated `docs/DATAFLOW_REPORT.md` and `docs/DATAFLOW_GRAPH.{json,dot}`.
- `ci-tests.yml`: analyzer `--self-check` runs in CI; report generation is advisory.

Why: the monolith communicates via files under `results/<TS>/`; a stage writing a
file nobody reads (or reading a file nobody writes) fails silently and looks like
"0 findings" instead of STARVED/ERROR. This turns that into a visible graph.

Offline suite: **453 passed**. No behavior change to the pipeline.

---

## 2026-11-07 — Integration gaps: archive yield + smart_403 fuel

Root causes (from superdrug e34dc2d measurement):
- archive_sensitive: OOS sensitive URLs filled the collect budget, then scope
  filter wiped the list → candidates_considered=0 (skipped live seed).
  Fix: scope at collect-time; seed only if in-scope list empty; add historical boards.
- smart_403: collect_blocked_urls too narrow/fragile → endpoints_selected=0 despite
  AC non-NOISE. Fix: robust engine_results + diffs + blocked_surface boards.

Not a WAF/IP fix. Not new stages.

---

## 2026-11-07 — Expand wayback important-ext families (additive)

- Stage remains separate from archive_sensitive / derived_disclosure
- Added office/docs (pdf/doc/xls/csv/ppt), keys, dumps, source residue, debug panels
- No removal of prior stages

---

## 2026-11-07 — Wayback important file-extension live filter

- Stage: historical URLs × important extensions → probe → keep 200/404
- Body classify on 200; HISTORICAL_404 tracked for forgotten paths
- Budget by hunting_mode; scope fail-closed; never CONFIRMED

---

## 2026-11-06 — Hub tips → bounded pipeline gains

- Present vs historical URL lanes (Katana vs Waymore/wayback)
- Passive cloud URL hints (S3/GCS/Azure/Firebase) before cloud engine
- Smart 403: case-mix + PUT/method-override prioritized under cap
- Documented rejects: bulk 5k 403 list, blind Shodan

---

## 2026-11-06 — P0 exposure matchers + sourceMappingURL + off-by-slash

- Nuclei-style git_config matchers; actuator/env; new families (firebase, compose, properties, graphql, heapdump, s3_listing)
- Misconfig paths: nginx off-by-slash git, heapdump, docker-compose, firebase, config.properties
- Parse `sourceMappingURL` from JS bodies (capped) before sibling `.map`
- Offline matcher benchmark + docs/EXPOSURE_DATAFLOW.md
- Still never auto-CONFIRMED

---

## 2026-11-06 — Cross-stage exposure feed

Methodology (wayback/JS → sensitive board → live probe), aligned with common BB recon practice:
- `scripts/build_exposure_feed.py` merges urls/js/live/cloud hints → `urls/sensitive_files.txt`, `urls/juicy.txt`, `live/cloud_buckets.txt`
- Workflow runs feed **before** priority/derived disclosure probes
- Derived probes also read sensitive_files + linkfinder + juicy
- Still never auto-CONFIRMED

---

## 2026-11-06 — Exposure yield: misconfig paths + dorking/cloud/archive

- Derived disclosure prioritizes live-host × high-ROI misconfig paths (env/git/actuator/swagger/sql/…)
- Default budget 120; workflow passes budget explicitly
- Dorking: BBCI_GH_TOKEN chain, max 5 priority queries, 6s sleep, one Retry-After retry
- Cloud: active GET on name_guess when hostname embeds target label; probe cap 30
- Archive sensitive: seed live hosts when URL lists yield 0 sensitive candidates
- Goal: more CONTENT_SUPPORTED / real exposure leads without auto-CONFIRMED

---

## 2026-11-04 — Fail-closed OR/SSRF/blocked_surface + resolve order

- OpenRedirect + SSRF: no TARGET/apex → zero candidates (fail-closed)
- blocked_surface: no TARGET → write 0 rows
- resolve_target_domain: prefer results `target_profile` over process TARGET env
- Test isolation for scope-at-write interactions
- Offline: **428 passed**

---

## 2026-11-04 — Final regression audit + test isolation

- Root cause: R2 scope filter + polluted TARGET=example.com emptied superdrug fixture diffs in AC test order
- Fix: response_diff subprocess gets TARGET=superdrug.com; TARGET popped in AC test finallies
- SSRF OOB test aligned to unique fire label + stable_key
- Offline suite: **425 passed**
- See AUDIT/FINAL_REGRESSION_AUDIT_2026-11-04.md

---

## 2026-11-04 — R5 workflow hygiene

- Deduplicated broken double `Priority host status → blocked_surface` step; single step runs `build_blocked_surface` then `probe_priority_host_status`
- Fixed broken multi-line `printf` JSON for github_recon phase (R3 residual YAML damage)
- Moved legacy `01.yml` and `Eg hunter.yml (2)` to `_legacy_disabled/*.disabled` (not loaded by Actions)
- Added `.github/workflows/README.md`

---

## 2026-11-04 — R4 discovery_status + evidence scope on engine results

- `PathPrediction.to_dict`: `discovery_status=GENERATED`
- `meta/endpoints.jsonl`: OBSERVED (param intel) / PASSIVE_DISCOVERED (linkfinder) / GENERATED (predicted_paths merge)
- `Evidence.to_dict`: attaches annotate_scope for all detection engines
- Hunter: demote GENERATED hypotheses to RESEARCH_CONTEXT
- Tests: `test_discovery_status_r4.py`

---

## 2026-11-04 — R3 GitHub phase honesty + Smart403 scope meta

- `run_github_exposure_slice.py`: ERROR/PARTIAL/EMPTY_VALID/OK phase enums; mirrors `github_recon.json`; 401 never EMPTY_VALID
- Workflow: respect slice phase; handle PARTIAL; avoid claiming EMPTY_VALID on unknown provider outcome
- Smart 403 findings: `scope_status` / `root_target` annotation when target known
- Tests: `test_github_exposure_phase_honesty.py`

---

## 2026-11-04 — R1/R2 scope at inventory write

- `pipeline/scope.py`: `annotate_scope`, `filter_urls_in_scope`
- `response_diff.py`: drop OOS rows before `response_diffs.json`; append `meta/scope_rejections.jsonl`
- `build_blocked_surface.py`: filter before write
- `probe_priority_host_status.py`: dual scope check retained/strengthened
- Tests: `tests/test_scope_filter_at_write.py`

Does not claim every engine writer annotated yet (R1 progressive).

---

## 2026-11-04 — Audit batch: metrics clusters, hunter scope, final_report

Continues Comprehensive Workflow Audit without redesign:

1. **metrics_builder:** cluster DUPLICATE/INTERESTING by host+class+length (fixes 103 DUPLICATE / 0 clusters inconsistency); SF evidence carries length
2. **hunter_queue_builder:** drop out-of-scope hosts (fail-closed); demote admin `/login` surfaces from LEAD/HIGH_SIGNAL → RESEARCH_CONTEXT
3. **build_run_final_report.py:** aggregate GATE/EASY_WINS/metrics/health → `triage/final_report.md` + `.json` (no invented findings)
4. **RRP bundle:** invokes final report after other triage surfaces

Tests: metrics clusters, hunter OOS filter, final_report writer. SI→Hunter OFF.

---

## 2026-11-04 — P0 evidence: AC empty-redirect + Smart 403 SPA noise

Per Comprehensive Workflow Audit (Cloudinary #194–#196 / Vimeo contamination notes):

- **AccessControlEngine.detect:** 308/3xx empty body → NOISE; 404/429 → NOISE (not bypass)
- **AccessControlEngine.verify:** never HIGH_SIGNAL for empty redirect / 404 / 429 / edge 52x; large generic HTML stays LEAD
- **Scope:** OOS (e.g. vimeo on cloudinary target) still stripped in generate_candidates (fail-closed)
- **smart_403 is_interesting:** reject empty redirect, calib SPA fingerprint, status-only near 404 size
- Tests: `test_access_control_evidence_p0.py`, `test_smart_403_evidence_p0.py` + existing AC suite

Does not claim full report layer rewrite. SI→Hunter OFF. No bulk Nuclei.

---

## 2026-11-04 — Weekly reconciliation (repo authoritative)

**Window:** 2026-10-28 → 2026-11-04  
**main tip:** `52095d131efa2ff40a9972e5c2a1c013269f9b32` (PR **#124**)  
**Open PR:** [#125](https://github.com/Tawffik/BugBountyCI/pull/125) `feat/exposure-signature-desk` @ `7474263` (not merged)

**Contracts held (unchanged):** SI→Hunter OFF · bulk Nuclei NOT_RUN · no auto-CONFIRMED · ERROR≠EMPTY · PARTIAL≠CLEAN · RATE_LIMIT≠clean · soft-fail stages · no vanity caps

### Merged on main (newest → older)

| PR | Date | Summary |
| --- | --- | --- |
| **#124** | 11-03 | Content-disc + historical OOS residual scope |
| **#123** | 11-03 | Fuzz / filter_arjun / SSRF / OR audit gaps |
| **#122** | 11-03 | Report improvements (archive, maps, SSRF OOB, smart_403) — no new stages |
| **#121** | 11-03 | Strict first-party vs third_party disclosure |
| **#120** | 11-03 | ASN live-only promote · secret redact · QG DEGRADED_ENGINE · self-heal · CI tests |
| **#119** | 11-03 | **P0 Scope Firewall** fail-closed empty target |
| **#118** | 11-03 | In-scope hosts only + priority status → AC |
| **#117** | 11-03 | GitHub kept=0 root fix + disclosure classify |
| **#116** | 11-02 | Priority fuzz hosts + Arjun phase honesty |
| **#115** | 11-02 | blocked_surface + JS priority re-filter + AC feed |
| **#114** | 11-02 | Wolf offline + passive params |
| **#113** | 11-02 | Q-bar in GATE_0 / QUALITY_GATE |
| **#112** | 11-02 | Priority honesty + integration Q-bar |
| **#111** | 11-02 | Ledger run history / quality bar (docs) |
| **#110** | 11-02 | TLS absorb + priority refresh path |
| **#109** | 11-02 | Host filter for Arjun + info-disclosure |
| **#108** | 11-02 | Arjun seed + priority katana extraction |
| **#107** | 11-02 | tlsx + priority Arjun/gf/katana |
| **#106** | 11-02 | Ledger + recon complementarity doc |
| **#105** | 11-02 | **Naabu → nmap -sV** service layer |
| **#104** | 11-02 | Tight URL priority + GH error detail |
| **#103** | 10-30 | github_recon RATE_LIMIT/ERROR honesty |
| **#102** | 10-30 | Dorking registry (Notion) + optional runner |
| **#101–#98** | 10-30 | URL/ASN priority feeds + disclosure matrix + tests |
| **#97** | 10-30 | README/Notion tip sync |
| **#96** | 10-30 | Early archive probe + disclosure_family_rollup |
| **#95–#91** | 10-29 | Easy-wins fix · ParamIntel after fuzz · Smart Fuzz hardening |
| **#90–#85** | 10-29 | Archive mile · GH token · Easy-Wins/Dork board · Evidence/Opportunity · Quality+Delta |
| **#84–#83** | 10-29 | Runner label ubuntu-latest / Sengi optional |

### Direction locked this week

1. **Scope integrity first** (#119–#124): fail-closed, in-scope hosts for fuzz/AC, OOS drop on historical/active lists.
2. **Discover → analyze complements** (#105–#115): Naabu→nmap; URLs→priority; JS→priority re-filter; blocked_surface→AC.
3. **Disclosure family honesty** (#117,#121,#96,#100): first-party backups; GitHub keep logic; early archive; Desk/Easy-Wins path.
4. **Operator surfaces** (#85–#88,#96): GATE / Quality / Delta / Easy-Wins / Smart Dork — LEAD only.
5. **Smart Fuzz** (#91–#94): hostname-first; ParamIntel **after** content discovery.

### Open / not LIVE_VERIFIED

| Item | Status |
| --- | --- |
| **#125 Exposure Signature Desk** | Open PR — cross-stage CONTENT_SUPPORTED rollup; RRP before Desk/Easy-Wins; 229 tests on tip offline |
| Authorized E2E on tip `52095d1+` | Still needed for LIVE_VERIFIED of #117–#124 |
| `BBCI_GH_TOKEN` code-search quality | Ops — RATE_LIMIT/ERROR still possible without capable PAT |
| Full `docs/dorking_engine.py` scrape | Non-default (Blueprint) |
| Export JSONL full-row validation | Older debt |
| Cloud name_guess | Active GET gated to in_scope only (#119) |

### Notion sync rule

After merge/run: update **Fix Control Center** first (this ledger is code-side mirror). Master Architecture only if direction changes. Do not treat Notion prose as LIVE_VERIFIED.

### Non-goals (still)

Vanity caps · bulk Nuclei · dork→Hunter · SPA/403/map as CONFIRMED · empty disclosure = secure target · new recon tools without measured gap.
## 2026-11-04 — Export JSONL full-row validation + historical_pivot honesty

**Branch:** `fix/export-jsonl-full-validate`

- `validate_pipeline_exports.py`: scan up to 50k JSONL rows (was first 3 only); report PARSE/SCHEMA row counts
- Optional validate `meta/exposure_desk.json` when present (post-#125)
- `write_pipeline_exports`: `historical_pivot` status from total/counts (empty/blocked/error/ok) — no hard-coded ok
- Tests: `tests/test_validate_pipeline_exports.py`

Does not remove workflow `|| true` soft-fail (ops still see FAIL in logs). SI→Hunter OFF unchanged.
## 2026-11-04 — Post-export health Step Summary honesty

**Branch:** `fix/post-export-health-summary`

- `sync_pipeline_health_md.py`: still rewrites MD Overall from `engine_health.json`
- **Also** appends **Post-export health (authoritative)** to `GITHUB_STEP_SUMMARY` after exports (fixes early HEALTHY vs late DEGRADED drift #167)
- Supports DEGRADED_ENGINE label; validates enum includes it
- Tests: `tests/test_sync_pipeline_health_md.py`

No scanner changes. SI→Hunter OFF.
## 2026-11-04 — Exposure Signature Desk (cross-stage, LEAD only)

**Branch/PR:** `feat/exposure-signature-desk` · [#125](https://github.com/Tawffik/BugBountyCI/pull/125)

**Intent (Notion-aligned):** unify CONTENT_SUPPORTED / PATH_LEAD from existing stage artifacts for operator triage — not a new recon scanner, never CONFIRMED.

**Sources consumed (read-only):**
- info_disclosure probe/derived/archive/historical JSONL
- path lists (git/backup/config/dir listing)
- source_maps, js/secrets_high, github_exposure candidates
- priority sensitive URL patterns, cloud summary pointers

**Wiring:** `run_rrp_triage_bundle.sh` → desk **before** Disclosure Desk + Easy-Wins; `build_easy_wins` surfaces `exposure_signature` first; Disclosure Desk pointers link EXPOSURE_SIGNATURES.

**Safety:** SPA/WAF/AUTH noise dropped; soft-fail via RRP `run_if`; SI→Hunter still OFF; bulk Nuclei still OFF; no scope expansion.

**Tests:** `tests/test_exposure_signature_desk.py` + full suite **229 passed** on PR tip offline.

**Ops next:** merge #125 → one authorized light/normal run → open `triage/EXPOSURE_SIGNATURES.md` + `EASY_WINS.md` first; empty signature on hardened target is valid.

---

## 2026-11-03 — Remaining integrity: content-disc + historical

- Content Discovery common.txt ffuf: hosts only via filter_arjun --target
- Historical pivot validation: explicit out_of_scope NOT_RUN before GET
- Tip after #123: full scope path audit closed for residual active lists

---

## 2026-11-03 — Audit gaps closed (scope complete)

- filter_arjun_targets --target (Arjun + info-disclosure)
- smart_fuzzing: fallback only via scoped filter_arjun (no raw live)
- SSRF + Open Redirect generate_candidates skip OOS endpoints
- Tests: 220 passed

---

## 2026-11-03 — Report improvements cycle (no new stages)

- Archive sensitive probe: scope + target; CONTENT_LEAD needs sensitive body markers
- Source maps analysis/ subdir + merge (no wipe of prior writers)
- SSRF OOB: unique label per fire + stable_key
- smart_403 import fallback fail-closed

---

## 2026-11-03 — Master plan P0/P1 continue

- ASN active promote: **live_only** (no tier3 ASN-only into port scan)
- Secret redaction before artifact upload
- Quality Gate: engine_health DEGRADED → DEGRADED_ENGINE (not PASS)
- Self-heal: no silent overwrite of zero-track from payload
- CI Tests workflow on push/PR
- redirect_target_in_scope helper

---

## 2026-11-03 — P0 Scope Firewall (report execution start)

Per project master plan §5 P0 / §14 start order.

- `pipeline/scope.py`: **fail-closed** when target empty
- Access-Control: drop OOS candidates before probe
- Derived + priority disclosure probes: scope filter
- Cloud exposure **active GET only if scope_disposition==in_scope** (no name_guess probe)
- Workflow passes `--target` to priority disclosure
- 213 tests green

---

## 2026-11-03 — In-scope hosts only (evidence #196)

PD chain: discover broad → analyze narrow. #196 fed priority_api *URL lines* into profile/fuzz → vimeo/airtable + hosts_count=1499.

**Done**
- `scope_host.py` + `build_fuzz_host_list.py --target` (drop out-of-scope)
- `target_profile` unique in-scope hosts from URL lists
- `probe_priority_host_status.py` → blocked_surface for AC (admin/console 401/403)

Not added: new recon tools. Nuclei stays off.

---

## 2026-11-03 — Disclosure / Dork / Exposure root fixes (not cosmetic)

**Root cause (#196):** `run_github_exposure_slice` used `in_scope_url` requiring target domain in *repo/path*. Code search already matched content → **raw_items>0, kept=0 always**.

**Fixes**
- `keep_github_hit`: domain in blob OR base in repo OR secret-shaped path OR org prefix
- CDN vs first-party backup split (`classify_disclosure_leads.py`) — Desk prioritizes first-party
- Dork/GH query priority=0 for env+password/AKIA/API_SECRET (Intigriti/Medium high-ROI)
- Longer sleep between GH queries (rate limit was killing dork after ~3)

External refs: Intigriti secrets hunting; GitHub dork patterns (filename:.env password/AKIA).

---

## 2026-11-03 — Remaining flow fixes + full audit (post token rotate)

- Smart fuzz hosts: `build_fuzz_host_list.py` (priority_api → login → hostname_targets)
- target_profile hosts prefer priority_api/login when present
- Arjun: crash budget (stop after 3); phase after passive_params (`DEGRADED_TOOL` if passive feeds PI)
- Audit: 208 tests; integration hooks present; nuclei NOT_RUN heredoc only residual inline PY

GitHub path: operator rotated token — verify on next live run (not code).

---

## 2026-11-03 — Flow-wide discover→analyze (blocked surface, JS→priority, AC)

Pattern same as naabu→nmap: fast surface then deeper use.

| Discover | Analyze / feed |
|----------|----------------|
| httpx status on live | `blocked_surface.jsonl` (401/403) |
| JS api/swagger/graphql paths | merge into urls + **re-run priority filter** |
| blocked_surface + response_diffs | Access-Control candidates (not fuzz-only) |

Alterx→dnsx already on main. GitHub token still ops.

---

## 2026-11-03 — Post-#194 proactive feeds (wolf offline, passive params)

Evidence from cloudinary #194: priority/tls/services OK; Arjun ERROR; WOLF_UNAVAILABLE; GitHub 401 ops.

**Code**
- Wolf missing → `config/wordlists/offline_dirs_fallback.txt` (`WOLF_OFFLINE_FALLBACK`)
- `passive_param_harvest.py` after Arjun → PI still gets params from priority/gf
- GATE_0 MD shows priority_high / priority_inventory
- PI reads `targeted/passive_params.txt`

Not fixed here: GitHub token 401 (secrets), Arjun upstream AttributeError.

---

## 2026-11-02 — Surface integration Q-bar in GATE_0 / QUALITY_GATE

Evidence: operators opened GATE but not meta/integration_quality.json.

- GATE_0 counts: priority_high / priority_inventory; PARTIAL if integration_quality=FAIL or high≈all
- QUALITY_GATE finding `integration_quality`; FAIL blocks clean verdict
- github_exposure_slice prefers BBCI_GH_TOKEN in argparse defaults

---

## 2026-11-02 — Series audit: priority honesty + integration Q-check

Internal (runs #190/#192) + code: juicy→high and broad RE_PATH could keep high≈all even after unknown→inventory.

**Fixes**
- `url_priority_filter`: tighten RE_PATH (drop booking/patient/users? marketing); **juicy only if classify=high**
- `integration_quality_check.py`: Q2–Q5/Q7 → `meta/integration_quality.json`; hooked URL collection + pre-upload
- External alignment: filter before heavy (PD-style) already; Q-bar enforces measurable high≪scanned

**Still ops:** BBCI_GH_TOKEN code search for Q5≠ERROR

---

## 2026-11-02 — Integration history, last-10 runs, quality bar (no dispatch)

**SHA tip at write:** `2420c30` (+ #103–#110 on main). **No workflow run yet on this tip.**

### What landed on main (code, not yet proven live)

| PR | Intent |
|----|--------|
| #103–#104 | operator_summary placement; priority filter classify (unknown → inventory) |
| #105 | naabu → nmap -sV → `live/services.jsonl` |
| #106–#107 | recon complements doc; tlsx SAN script |
| #108–#109 | extract Arjun seed / host filters from YAML heredocs |
| #110 | **tls absorb same-run**; priority → katana → **re-filter** → gf; Easy-Wins feeds services/priority |

### Data flow (code-intended, post-#110)

```
Scope → Subs/ASN → resolve → Live(httpx -td)
  → Ports(naabu → services.jsonl → tls_sans)
  → absorb_tls → live/hostname_targets
  → URLs wide → priority_filter → katana(priority) → priority_filter again → gf(priority_query_urls)
  → archive/JS/disclosure(priority) → Arjun(priority hosts) → PI(priority_*)
  → Easy-Wins + GATE + Desk + Hunter queue
  → nuclei = NOT_RUN (VulnRadar)
```

**North Star in code:** authorized recon → honest phase health → triage surfaces an operator can open in minutes. **Not:** paid bounty guarantee, auto-CONFIRMED, bulk nuclei.

### Last 10 Zero Track runs (artifacts reviewed)

| Run | Target | Conc. | SHA | Notes |
|-----|--------|-------|-----|-------|
| #192 | doctolib.fr | success | `0960582` | FUNNEL_OK; urls~7.6k; **priority_high≈all (7709/7719)** = pre-#104 filter semantics; dork/gh **ERROR**; wolf UNAVAILABLE; no services/tls meta |
| #191 | — | cancelled | `0960582` | no artifacts |
| #190 | superdrug.com | success | `0960582` | FUNNEL_OK; all~96k; **priority_high=594588 on unique scan (broken filter)**; ASN inv 733→promoted 300; dork/gh ERROR; operator_summary present |
| #189 | superdrug.com | success | `125494b` | FUNNEL_OK; smaller URL set; same dork/gh ERROR pattern |
| #188 | superdrug.com | **failure** | `125494b` | PARTIAL; **0 subs/live/urls** — scope guard / early abort (no authorized_open_scan path) |
| #187 | superdrug.com | success | `98a429e` | FUNNEL_OK; urls~4.5k; **no url_filter_stats**; gh RATE_LIMIT |
| #186 | aiven.io | success | `98a429e` | FUNNEL_OK; urls~47k; gau large; ASN inv huge→cap 200; gh RATE_LIMIT |
| #185 | ably.com | success | `98a429e` | (artifact present; not fully re-parsed here) |
| #184 | superdrug.com | success | `98a429e` | success series |
| #183 | superdrug.com | success | `fb675d6` | earlier tip |

### Cross-run truths (not patch stories)

1. **Pipeline completion ≠ quality.** success + FUNNEL_OK coexists with priority_high≡universe and GitHub ERROR.
2. **GitHub/dork systematically non-OK** on these runs: ERROR or RATE_LIMIT → candidates 0. Root is **token/quota/scopes**, not missing query registry alone.
3. **WOLF_UNAVAILABLE** repeats → smart fuzz uses fallback wordlist; still DIFFS_GENERATED.
4. **#104–#110 never executed on Actions** in this set — all success runs are ≤ `0960582`. Cannot claim live improvement from those PRs yet.
5. **URL count swings** (4.5k → 96k on superdrug) track collection/filter/source health and caps, not a single “ASN broken” narrative; GATE documents ASN promote caps explicitly on #190.
6. **#188** is the control case for scope failure: empty surface, PARTIAL — do not read as target hardness.

### Quality bar before next dispatch (anti-patchwork)

Do **not** treat another tool PR as progress until:

| Gate | Evidence required |
|------|-------------------|
| Q1 | Run on **tip ≥ `2420c30`** |
| Q2 | `meta/url_filter_stats.json`: **priority_high << unique_urls_scanned** (inventory > 0 when noise exists) |
| Q3 | `live/services.jsonl` exists when ports non-empty; optional `port_service_summary` |
| Q4 | `meta/tls_san_summary` and/or `tls_absorb_summary` written (even EMPTY/tlsx_missing is honest) |
| Q5 | GitHub/dork: either **candidates > 0** or status **RATE_LIMIT/ERROR with explicit reason** — not silent empty-as-clean |
| Q6 | GATE_0 FUNNEL_OK or PARTIAL with reasons matching artifacts |
| Q7 | operator_summary present with pipeline_state |

If Q2 fails after #104 code: **bug in classify path on that tip**, not “run again.”  
If Q5 always ERROR: **fix token scopes**, not expand dork registry.

### Explicit non-goals this cycle

- No bulk Nuclei return  
- No “success + 0 confirmed = project failed”  
- No run until operator accepts Q1–Q7 as the success definition for that run  

---

## 2026-11-02 — Recon complementarity: tlsx / Arjun seed / gf priority / katana

**PR:** feat recon complements on tip after #105.

### Code
- `scripts/tls_san_enrich.py` after port service: IPs → **tlsx** SAN/CN → `subdomains/tls_sans.txt` (merge all_subs); install **tlsx**
- Arjun seed prefers **priority_api / priority_high / login_flows** hosts before hostname_targets
- **gf** runs on **priority_query_urls** (fallback capped all) after `url_priority_filter`
- Bounded **katana** depth-2 on ≤8 priority hosts → `katana_priority.txt` merge into all

### Contracts
Soft-fail · LEAD/inventory · no bulk Nuclei · scope filter on tls hosts when TARGET set

---

## 2026-11-02 — Runs #187–#190, priority tighten, port service layer

**main tip:** `7f27987` (after **#104**, **#105**).

### Live evidence (superdrug.com)

| Run | SHA | urls/all | priority layer | GitHub phase honesty | engine_health | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| **#187** | `98a429e` | ~4.5k | none | RATE_LIMIT labeled EMPTY_VALID | DEGRADED | Pre-priority stack |
| **#189** | `125494b` | ~3.5k | none | ERROR → EMPTY_VALID | OK | operator_summary present |
| **#190** | `0960582` | **~96k** | present but **~100% high** (bug) | ERROR → **ERROR** (#103) | OK | waymore huge; dorking ran ERROR/0 |

### Code shipped after #190 analysis

| PR | Intent |
| --- | --- |
| **#103** | `github_recon` phase respects RATE_LIMIT/ERROR (no false EMPTY_VALID) |
| **#104** | `url_priority_filter`: unknown non-static → **inventory** not high; score + `URL_PRIORITY_HIGH_CAP` (25k); richer GitHub HTTP error detail |
| **#105** | **Naabu → service analysis**: `port_service_enrich.py` (`nmap -sT -sV` on open ports only, soft-fail); `live/services.jsonl`; apt `nmap` |

### Idea (operator): tool complementarity — discover fast, analyze deep

Pattern: **tool A discovers surface quickly → tool B analyzes only that surface**.

- **Ports:** Naabu (open) + Nmap -sV (service) — **implemented #105** (httpx nonstd ports already existed).
- Same pattern applies across recon (see `docs/RECON_TOOL_COMPLEMENTARITY.md`).

### Contracts held

SI→Hunter OFF · bulk Nuclei NOT_RUN · no auto-CONFIRMED · soft-fail enrich · inventories retained · priority does not shrink `all.txt`.

### Still open (ops / next research)

1. Authorized run on `7f27987+` → verify `url_filter_stats` high << scanned; `services.jsonl`; dorking executions error body if still ERROR.
2. **`BBCI_GH_TOKEN`** must allow **code search** (401/ERROR on #190).
3. Optional next complements (not coded): tlsx after dnsx IPs; httpx tech on service LEADs only; Katana depth only on priority hosts.
4. Full `dorking_engine.py` scrape remains non-default.

### Non-goals

Vanity caps · bulk Nuclei return · dork→Hunter · Nmap full ASN without cap.

---

## 2026-10-30 — URL/ASN priority feeds + disclosure/dork wiring (#98–#100)

**main tip after merges:** `6cb13b3` (PR **#100** on top of #98/#99).

### Done (code)
| PR | Change |
| --- | --- |
| **#98** | Wider URL timeouts/limits; `url_priority_filter.py` → `priority_{high,params,api,inventory}` + `meta/url_filter_stats.json`; `all.txt` retained; URL Collection step 100m |
| **#99** | `asn_priority_select.py` (live-adjacent /24 first, default promote cap 300); port_scan uses priority list; feeds archive/PI/wordlist/target_profile/vocabulary/cloud from priority layers |
| **#100** | Info-disclosure hosts 10→25, probe cap 80, soft budget 1500s, more backup/config paths; `probe_priority_disclosure_urls.py`; archive SENS expanded; `run_dorking_optional.py` invoked after GitHub slice |

### Contracts held
SI→Hunter OFF · bulk Nuclei NOT_RUN · no auto-CONFIRMED · ERROR≠EMPTY · RATE_LIMIT≠clean · soft-fail on new steps · inventory files not truncated for vanity

### Still open (ops)
1. Authorized run on tip `6cb13b3+` → Desk / Easy-Wins / `url_filter_stats` / `asn_priority_stats` / `priority_disclosure_summary` / `dorking/summary.json`
2. Repo secret **`BBCI_GH_TOKEN`** (code search) required for non-ERROR GitHub/dork results
3. Notion Fix Control was behind at #96 tip — reconcile to this SHA after live verify
4. Full `docs/dorking_engine.py` remains non-default (Passive Intelligence blueprint)

### Non-goals
Raise caps for vanity counts · restore bulk Nuclei · dork hit → Hunter · treat SPA/403 as CONFIRMED

---

---
## 2026-10-30 — Notion + README reconciliation

- Notion Fix Control Center + Master Architecture updated to main `057a8d9` / PRs #82–#96
- README capabilities/SHA/RRP/disclosure family aligned with tip
---
---
## 2026-10-30 — Disclosure family: early archive + GATE rollup

- Archive sensitive probe after URL QG (budget 25); export refresh budget 40
- QUALITY_GATE disclosure_family_rollup (probes/derived/maps/archive/github)
- Next steps prioritize DISCLOSURE_DESK + EASY_WINS
---
---
## 2026-10-29 — Audit: easy_wins syntax corruption

- Fixed broken dict kind in build_easy_wins (smart_fuzz_interesting)
- Full py syntax sweep clean; 362 tests
---
---
## 2026-10-29 — Phase order: ParamIntel after Fuzz

- Moved Parameter Intelligence after Content Discovery Fuzzing
- Before Access-Control / Open-Redirect / SSRF consumers
- Did not remove stages; IP-spoof remains gated by ENABLE_WAF_BYPASS
- Regression test workflow order
---
---
## 2026-10-29 — P2 Smart Fuzz integration

- body samples for top INTERESTING hits (budget)
- passive sensitive URL path seeds → wordlist (same-run)
- archive live leads → wordlist when present
- common.txt fallback_status.json transparency
- operator_summary + Easy-Wins consume body/fallback
- 360 tests green
---
---
## 2026-10-29 — Audit fix: summary before exit + OOB token

- write_operator_summary_safe before every exit 0 (was dead code after exit)
- OOB_NOT_SEEN machine token restored for Hunter contracts
- regression tests: hostname-first, wolf status, summary placement
---
---
## 2026-10-29 — Smart Fuzz Intigriti hardening

- hostname-first target_profile (filter CDN IPs)
- wolf_status.json WOLF_UNAVAILABLE/EMPTY visible
- wordlist shares raised under normal; wolf still cannot dominate (tests)
- operator_summary.json → QUALITY_GATE + Easy-Wins
---
---
## 2026-10-29 — Finish promised Tips mile + ranking

- archive_sensitive_probe: filter passive URLs → live probe → snippet
- Easy-Wins consumes archive_live_probe
- Hunter ENGINE_TIER: ssrf-v1 demoted so differentials do not dominate
- Cloud summary: clues_not_vulnerabilities operator label
---
---
## 2026-10-29 — Easy-Wins + Smart Dork Board

- triage/EASY_WINS.md from existing artifacts (Tips lane first)
- triage/SMART_DORK_BOARD.md: Google/Bing/DDG/GitHub UI/GitLab/Docker Hub URLs (no scrape)
- Expanded github_exposure + dorking registries: k8s, gitlab-ci, docker, jenkins
- Why dorking felt empty: API RATE_LIMIT; board always emits operator links
---
---
## 2026-10-29 — Post #185-187 claim language fix

SSRF/hunter operator prose no longer implies HIGH_SIGNAL without OOB.
---
---
## 2026-10-29 — Evidence Graph surface + Opportunity board (Notion 3+6)

Continues smart-workflow layer without new scanners:

- `triage/EVIDENCE_GRAPH.md` rolls up existing `meta/relationships.jsonl`
- `triage/OPPORTUNITY.md` ranks **review time** from Quality Gate, Delta, graph, Hunter text
- Still never auto-CONFIRMED; Historical/Hidden remain prior stages (GitHub slice, derived probes)

---
---
## 2026-10-29 — Quality Gate + Delta Hunter v1 (Notion P0)

Implements the top two “smart workflow” ideas without new recon tools:

1. **Quality Gate** (`scripts/build_quality_gate.py`)
   - Aggregates phases / url_sources_health / engine_health / funnel
   - Writes `triage/QUALITY_GATE.md` + `meta/quality_gate.json`
   - ERROR/PARTIAL critical → BLOCKED; passive fail → DEGRADED_SOURCES; rate limit → DEGRADED_PROVIDER

2. **Delta Hunter** (`scripts/build_delta_hunter.py`)
   - Optional `--prev-dir` / `PREV_RESULTS_DIR`
   - Without prev → status NOT_AVAILABLE (honest)
   - Change ≠ vulnerability

3. **Wiring**
   - `run_rrp_triage_bundle.sh` now runs funnel → quality → delta → secrets → exposure → desk
   - Zero Track calls the bundle **after** `write_pipeline_exports` (RRP was script-only before)

Contracts unchanged: SI→Hunter OFF, Nuclei bulk OFF, auto_confirmed policy.

---
---
## 2026-10-29 — Default runner ubuntu-latest (Sengi App not attached)

Sengi label `sengi-standard-2-ubuntu-2404` leaves jobs QUEUED with zero matching
runners until the Sengi GitHub App is installed on Tawffik/BugBountyCI via
https://app.sengi.run (browser OAuth — cannot be completed with PAT alone).

Default workflow_dispatch runner is now **ubuntu-latest** so Zero Track always
starts. Operators can still select sengi when App is connected.

---
---
## 2026-10-27 — waymore works without keys; harden empty-run

#175: waymore ~586k with no URLSCAN/VT keys.
#176: waymore 0 — same "no keys" log + CommonCrawl connection error (flaky provider).

Fixes:
- Always retry waymore once if empty (longer timeout, -p 3) — keys still optional
- Health: classify provider_connection_error before missing_api_keys for empty waymore

---
---
## 2026-10-27 — Health honesty + GitHub query budget (post-#176)

Audit of run #176 (success, FUNNEL_OK, but overall DEGRADED + empty GitHub):

1. **DEGRADED drivers:** informational flags (e.g. empty gau) and provider 429 were treated like integrity failures.
   - Fix: `_flag_degrades_overall` — ℹ️ / rate_limit / SOURCE_EMPTY do not force DEGRADED.
2. **GitHub 17 queries → 429:** default_max_queries=8, priority ordering, early stop (already #80).
3. **historical_validation:** if all outcomes BLOCKED_OR_RATE_LIMITED → status `blocked` (not fake pure ok).
4. GATE_0 reason when `meta/github_exposure_rate_limited` present.

No change to SI→Hunter, Nuclei OFF, caps, or CONFIRMED policy.

---
---
## 2026-10-27 — Unify GitHub search + dedupe ID paths

- Removed dual GitHub code-search (inline curl loop + slice) → **single** `run_github_exposure_slice.py`
- Registry expanded with former secret-oriented queries (17 total)
- Slice writes `github_recon_raw.txt` (`repo :: path`) for filter compatibility
- Removed swagger/openapi paths from info-disclosure list (keep dedicated swagger step)
- metrics/pprof/humans retained on ID path list

---
---
## 2026-10-27 — Playbook integration (GitHub slice + dorking contracts)

Notion: Bug Bounty Hunting Playbook — High-Signal Tips (2026-10-27).

- `config/github_exposure_queries.json` — Playbook §2–3 domain-scoped queries
- `scripts/run_github_exposure_slice.py` — provider status enum; LEAD only; wired after github_recon
- Path probes expanded: metrics, pprof, swagger/openapi, humans.txt, .env.development
- `scripts/run_dorking_optional.py` + registry; `dorking-optional.yml` uses contract runner first
- Disclosure Desk section for github exposure slice
- `docs/PLAYBOOK_ZERO_TRACK_INTEGRATION.md` — map Playbook → stages

Never auto-Hunter from dorks; never CONFIRMED from search hits.

---
---
## 2026-10-27 — Derived disclosure probes P1a

- `scripts/run_derived_disclosure_probes.py`: JS files → `.map`; endpoint/URL paths → `.bak`/`.old`/`.orig`/`~`
- Budget default 80; body classifier; never CONFIRMED
- Artifacts: `info_disclosure/derived_probes.jsonl`, `derived_probes_summary.json`, phase `derived_disclosure`
- Appends content-supported maps/backups to existing lists; Disclosure Desk section 8
- Tests: `tests/test_derived_disclosure_probes.py`

---
---
## 2026-10-27 — Disclosure Desk P0 (ID family)

Implemented Phase 1 of `docs/INFO_DISCLOSURE_EXECUTION_PLAN.md`:
- `scripts/build_disclosure_desk.py` → `triage/DISCLOSURE_DESK.md` + `meta/disclosure_desk.json`
- Hooked via `run_rrp_triage_bundle.sh` (same path as GATE/SECRETS/EXPOSURE)
- GATE_0 “Operator next” points at the desk
- Tests: `tests/test_disclosure_desk.py`

No new active probes; no CONFIRMED; SI→Hunter still OFF. Phases 2–4 (derived paths, GitHub slice, dorking) remain open.

---
---
## 2026-10-27 — ASN/CIDR operator truth (not cap loosening)

**User signal:** ASN/CIDR “looked smaller” than older runs.

**Evidence (#175):** asn_ips file ~2304 / available 2120 / **promoted 200** under `asn_port_ip_cap` & `ip_live_cap`. Inventory was healthy; promotion was intentional.

**Change (no cap increase):**
- `GATE_0` + `funnel_gate.json` show ASN inventory vs promoted + caps
- Explicit reason when inventory >> promoted
- `scripts/write_asn_discovery_phase.py` + workflow hook → `meta/phases/asn_discovery.json`
- Note: low live ≠ asnmap failure

Does **not** raise ASN_PORT_IP_CAP / IP_LIVE_CAP (North Star: not chasing bigger numbers).

---
---
## 2026-10-27 — Final closeout (JS endpoints, health sync, SARIF, cloud noise)

Safe incremental fixes only — no contract changes (no auto CONFIRMED, Nuclei stays OFF):

1. **JS endpoints materialization** — `normalize_linkfinder.py` writes `js/endpoints.txt` + `js_deep/linkfinder_endpoints.txt` (API_ROUTE+WEB_ROUTE) so downstream/representation/operators have a stable path (was missing on #175).
2. **Health MD sync after exports** — `write_pipeline_exports.py` calls `sync_pipeline_health_md` so Overall matches `engine_health.overall` after recomputation.
3. **Nuclei SARIF** — skip upload explicitly when phase `NOT_RUN` (expected on Zero Track).
4. **Cloud origin sanitize** — strip tool banners; keep IP/hint lines (`sanitize_cloud_origin_outputs.py` after CloudFail step).

Prior closeouts retained: Smart403 RD (#69), hunter_queue priority_class (#70), cloud V1, triage honesty.

Tests: `tests/test_finalize_closeout_helpers.py` + prior suites green.

---
---
## 2026-10-27 — Final fix: hunter_queue empty (priority_class)

**Root cause (#175):** `load_cloud_exposure_findings` omitted `priority_class`.
`render_markdown` sorted on `e["priority_class"]` → KeyError after `open(..., "w")`
truncated the file → **0-byte** `detection/hunter_queue.md`.

**Fix:**
- cloud loader sets `priority_class` / `engine` / `stable`
- `normalize_entry()` before sort/render
- atomic write via `.tmp` + `os.replace`
- tests: `tests/test_hunter_queue_priority_class.py`

Smart 403 RD fix already on main (#69). No contract changes (still LEAD max for cloud/403).

---
---
## 2026-10-26 — Cloud Exposure Intelligence V1

Implements Notion *Cloud Exposure Intelligence* gates as a **bounded** Zero Track phase:

- `pipeline/detection/cloud_exposure_engine.py` — passive harvest from urls/js + optional read-only GET (cap 12)
- Classifications: provider_clue / exposure_lead / content_supported — **never CONFIRMED**
- 403 AccessDenied = existence clue only; listing XML → content_supported
- Scope: `pipeline.scope` + name_guess / quarantine third-party
- Outputs: `detection/cloud_exposure_findings.jsonl`, `summary.json`, phase `cloud_exposure`, refreshes `live/cloud_buckets.txt`
- Hunter: `load_cloud_exposure_findings` → LEAD/INTERESTING only
- Workflow: replaces inline S3/GCS status loop in Extended Recon
- Tests: `tests/test_cloud_exposure_engine.py` (4)

Still **not** full product: no s3sec write tests, no CloudFront policy inference, no object brute force.
Status: IMPLEMENTED offline; live verification pending one authorized run.

---
---
## 2026-10-25 — Close remaining: triage honesty, WAF labels, export caps

### P0 Triage truth
- Extracted `scripts/run_triage_prioritization.py`; workflow step calls it.
- **Never auto `status=confirmed`** from source maps, backups, WAF, origin IP, CORS, takeover fingerprints.
- Buckets: `validation_required` | `lead` | `observed` only.

### WAF legacy
- Renamed `[ORIGIN-BYPASS-CONFIRMED]` → `[ORIGIN-IP-2XX-SIGNAL]`
- Step titles clarify signals-only / prefer Smart 403 for IP-spoof
- Edge anycast lines demoted to observed in triage

### P1 Export
- `meta/export_caps.json`: urls_jsonl_cap=5000, all.txt count, truncated flag

### Still deferred (explicit)
- Bulk Nuclei stays OFF
- Full active-request scope guard across every curl in monolith (PI + historical + smart_403 covered)
- Cloud exposure product
- Authorized light E2E after this merge (operator)
---

---
## 2026-10-25 — Smart 403 phase integration (Notion framework)

### Source
Notion page **Smart 403 Bypass Framework — Complete Research & Template**
(`403dac31-e880-8148-a3cf-c85c1b1ba2bb`): adaptive fingerprint, technique selection,
baseline + 404 calibration, FP rules (no login redirects, no 404-identical).

### Workflow placement (correct structure)
1. Early optional `ENABLE_WAF_BYPASS` host-root header probes (unchanged) — coarse.
2. Smart-fuzzing → Access-Control V1 (path mutations on blocked baselines).
3. **NEW** `Smart 403 Bypass (bounded)` — only observed 401/403 URLs, max 12 endpoints,
   adaptive technique caps, LEAD only → `detection/smart_403_findings.jsonl`.
4. Hunter queue ingests smart-403 as LEAD (never CONFIRMED).

### Redundancy policy
- Full Notion concurrent flood tool is **not** inlined as a free-standing CI job.
- Access-Control keeps small fixed mutations (+ a few high-value Notion suffixes).
- Smart 403 owns adaptive/header/extension/Azure-query set with calibration.

### Files
- `pipeline/detection/smart_403_engine.py`
- `scripts/run_smart_403.sh`
- workflow step after Access-Control
- `tests/test_smart_403_engine.py`
---

---
## 2026-10-25 — P0/P1: scope module, historical host-path, SSRF signal honesty, secrets noise, health flags

### Scope (P0-1)
- Added `pipeline/scope.py`: `in_scope_host` / `in_scope_url` / `resolve_target_domain` (single rule, suffix-safe).
- `historical_404_pivot.py` filters archive URLs to authorized apex; drops third-party hosts.

### Historical mining (P1-3)
- **STILL_LIVE** requires same-host path match (not path-only across hosts).
- Summary records `historical_dropped_out_of_scope`.
- Tests: `tests/test_historical_host_path_scope.py`, `tests/test_scope_module.py`.

### Triage / SSRF (P0-2, P1-7)
- SSRF `verify`: stable differential stays **LEAD** (no HIGH_SIGNAL without OOB_CONFIRMED).
- `hunter_queue_builder.demote_unconfirmed_ssrf` + wired in `load_detection_evidence`.
- Secrets review: treat source maps / CMS path-only / node_modules as noise.

### Health / exports (P1-4, P1-5)
- `missing_api_keys` on waymore → ℹ️ info flag (does not drive DEGRADED alone).
- URL export 5000-cap remains intentional; full surface stays in `urls/all.txt`.

### Explicit non-goals this change
- Bulk Nuclei **not** restored (SARIF upload already continue-on-error + gated on file).
- No VPS / Sengi requirement.
- SI→Hunter remains OFF; no CONFIRMED auto-promotion.

### Tests
53 focused + existing historical/ssrf/hunter/secrets scope tests green offline.
---

---
## 2026-10-16 — PR #51 merged: GitHub recon attribution + ID coverage
- **main SHA:** `35be087b5058f435a29c1ac7b3b2c3c9603b261c`
- **Root cause:** domain-scoped code-search hits dropped when domain only in file body (repo/path-only filter).
- **Fix:** `scripts/filter_github_recon.py` keeps secret-shaped paths under domain-scoped queries; drop reasons + summary JSON; phase NOT_CONFIGURED/EMPTY/OK.
- **Queries:** GH-01…GH-10 domain-quoted (no org:DNS); dorking_engine still IMPLEMENTED_NOT_INVOKED.
- **ID paths:** .env.production/.staging, secrets.json, config/secrets.yml.
- **Tests:** `pytest tests/test_filter_github_recon.py` (+ structural suite) offline pass.
- **Live E2E:** pending hunter run with GITHUB_TOKEN on this SHA.
---
---
## 2026-10-16 — Notion Fix Control Center reconciled; wordlist noise #50
- Notion overlay updated: main 27bbfd6→post-merge, #165 success, count regression SUPERSEDED (caps), gaps listed.
- #50: reject .html/versiony segments; sanitize predicted fuzz_paths on load. Offline tests pass. Live E2E still pending.
---
---

## 2026-10-16 — Canonical prompt slice: Run #165 + count regression localization

### Reconcile
- main HEAD at investigation start: `7199c6938e00`
- Run **#165** ID `38816345765`: **completed success** on SHA `7199c6938e00` (superdrug.com)
- Run **#163** capital.com on `4ff3db70ac85`; Run **#162** capital.com on `829140882be6`

### ASN/CIDR + URL count (capital 162→163) — not a discovery inventory regression
| metric | #162 | #163 | interpretation |
|--------|------|------|----------------|
| asn_cidrs | 5 | 5 | unchanged |
| asn_ips inventory | 28560 | 28560 | inventory preserved |
| live.txt | 28734 | 308 | **IP_LIVE_CAP / NAABU caps** (`resource_caps.json` present on 163) |
| ports.txt | 28630 | 500 | **naabu_ip_cap=500** |
| urls/all.txt | 4110 | 444 | downstream of smaller live seed, not ASN wipe |

Root cause of live/URL drop: intentional resource bounds (#17/#24), observable in meta. **No code change to raise counts.**

### Run #165 live verification of post-#41 code (superdrug)
- `detection/predicted_paths.json`: **300** (was 0 on capital #163 without id-shaped grammar)
- `hostname_targets` starts with admin-*/api-* (**#42 ranking**)
- `resource_caps.json` present; asn_ips inventory 285, promoted 200
- **Defect found:** `target_wordlist` contained `[hash.js] /about-us` from linkfinder ingestion

### Fix #48
Sanitize path candidates in wordlist_builder (strip bracket tags, reject static assets). Tests added. PR #48 merged.

### Status vocabulary
- Count regression (inventory ASN): **SUPERSEDED_WITH_EVIDENCE** (caps, not loss)
- #41–#47: **IMPLEMENTED** + partial live evidence on #165; wordlist pollution **FIXED** offline (#48), live gate pending next run
- Dorking: still IMPLEMENTED_NOT_INVOKED · SI→Hunter OFF

---

---
## CYCLE — remaining workflow gaps closed #46–#47
#46 linkfinder/admin → wordlist structural; tech-aware ID paths from tech.json
#47 api_urls → wordlist; Parameter Intelligence before Content Discovery
Order now: API → PI → Content Discovery (smart-fuzz)
---
---
## CYCLE — continued workflow audit #44–#45
#44 OpenAPI path extract + SA path dedup
#45 swagger_paths in wordlist structural tier
Live run 38780752972 still on 4ff3db7 (pre #41–#45) — need new dispatch for verification.
---
---

## CYCLE — full workflow audit (not only user-reported gaps)

### Method
Walked 74 Zero Track steps; compared producer→consumer timing vs capital.com artifacts.

### New findings fixed
**#43** API Discovery ran *after* Content Discovery → swagger empty during vocabulary/smart-fuzz. Reordered. vocabulary also reads urls/query_urls.txt.

### Already fixed earlier in chain
#41 structural predictions · #42 hostname hunter rank · #17–#40 caps/scope/integrity

### Confirmed remaining (not fixed this pass — intentional scope)
- Info-disclosure + Security Analysis: overlapping static path matrices
- dorking_engine IMPLEMENTED_NOT_INVOKED
- SI→Hunter OFF
- mid-run adaptive wordlist (V2, not V1)
- common.txt fallback only when smart-fuzz gate says so (by design)

---

---

## CYCLE — 2026-10-15 full-pipeline work-flow pass

### Goal (Notion/chat)
Scope → Discovery → Surface → Evidence → Hunter queue (signal, not raw volume).

### Week runs
162/163 capital.com: caps worked; smart-fuzz structural empty fixed in #41; hostname list was first-N.

### #42
hostname_targets hunter ranking (test/api/admin before static); token-boundary scores; interesting_ranked input.

### Still open
Info-disclosure static paths · dorking NOT_INVOKED · live adaptive wordlist mid-run

---

---

## CYCLE — 2026-10-15 smart-fuzz target specificity (work-flow, not new subsystem)

### Problem (operator)
Smart fuzz wordlist looked static; predicted_paths empty on live capital.com.

### Root cause
`pattern_predictor.predict` only did resource/{id}/action. Targets without id shapes → 0 structural paths → Wolf-heavy list.

### Fix #41
- sibling_leaf predictions from observed path roots/leaves (same target words only)
- wordlist: shrink Wolf when structural empty
- tests; id-based path preserved
- caps/scope/health #17–#40 untouched

### Verified offline
capital.com urls/all.txt → 80 sibling predictions (was 0). 292 tests pass.

---

---

## CYCLE — 2026-10-15 post-#39 scope contract hardening

### Start
`fe2aae65ecdb4a8d3e801aea2e19f2ab16a69b37`

### PR #40
**Defect risk:** Empty/whitespace `TARGET` env skipped filter while `target_profile.json` still held the authorized domain — silent boundary loss relative to #39.

**Root cause:** Single-source resolution (env only).

**Fix:** `resolve_target_domain` (--target → TARGET → profile → target.txt); `scope_mode`; trailing-dot host normalization; tests for empty-env + profile fallback.

**Contract:** Standalone unscoped still allowed when no sources exist; production workflow has TARGET in GITHUB_ENV and profile as backup.

### Live
Still outstanding.

---

---

## CYCLE — 2026-10-15 post-#38 independent defect (scope)

### Start
`3cea267257440861f12a18e3319cc794fddc7131`

### PR #39
**Defect:** `parameter_intelligence` included third-party endpoints from wayback/gf without TARGET host filter → SSRF/open-redirect candidates off authorized scope.

**Root cause:** Missing domain scope at map construction (pattern_predictor already had `in_scope` for the same class of pollution).

**Fix:** `_endpoint_in_scope` + `TARGET` env; `endpoints_dropped_out_of_scope` counter; regression tests.

### #36–#38
Verified present; not reopened.

### Live
Still outstanding.

---

---

## CYCLE — 2026-10-15 post-#37 integrity contract at MD source

### Start
`27d5e9d568b90cef4fce614ac9322a676f6ef6df`

### PR #38
**Defect:** `pipeline_health.md` producer only flagged arjun ERROR/PARTIAL; critical phase failures never entered MD (consumer-side #37 was the only defense).

**Root cause:** Incomplete phase→flag mapping in workflow health report.

**Fix:** `scripts/collect_phase_integrity_flags.py` + workflow invocation; tests for error/empty/malformed.

**Defense in depth:** MD produces honest flags; `write_pipeline_exports` still worst-of merges (#37).

### Live
Still outstanding.

---

---

## CYCLE — 2026-10-15 post-#36 lineage / reporting integrity

### Start
`6955c114ce9e3757808b50558c72e24510213e2b`

### PR #37
**Defect:** #36 incomplete — `pipeline_health.md` overwrote `overall` with HEALTHY and **replaced** phase-derived flags, erasing smart_fuzzing/access_control errors.

**Root cause:** MD overall/flags treated as exclusive authority after phase integrity was computed.

**Fix:** Merge flags; worst-of status ranking; final guard: phase integrity flags ⇒ overall ≠ OK.

**Regression:** `test_pipeline_health_md_healthy_cannot_erase_phase_error`

### Resource-cap env
`${VAR:-default}` handles empty string; no new defect proven for empty env bypass.

### Live
Still outstanding for #17/#24/#30.

---

---

## CYCLE — 2026-10-15 post-#34/#35 system-wide expansion

### Start
`7a82fce827059980bf723a61360c83e292438f38`

### PR #36
**Defect:** `engine_health.overall` only re-derived flags from arjun/nuclei, so critical phase `error` (smart_fuzzing parse failure, access_control malformed diffs) and `detection/metrics.json` `input_integrity.trusted=false` left overall=OK.

**Root cause:** Incomplete aggregation of phase integrity into overall status.

**Fix:** Critical phases list + phase_load_issues + detection metrics integrity → flags → DEGRADED.

**Pattern:** Integrity failure erased at reporting layer (related to #31–#35).

### Verified #34/#35 still present; 273 baseline tests green before change.

---

---

## CYCLE — 2026-10-15 system-wide discovery (post-7a00a0d)

### Start / End
`7a00a0d` → see git HEAD

### PRs
| PR | Defect | Fix |
|----|--------|-----|
| **#34** | Malformed engine_results/response_diffs → empty metrics looking clean | `input_integrity` on detection metrics; `baseline_meta.json` truncation |
| **#35** | Access-control [] on bad JSON → EMPTY_VALID; crash vs skip phase mix-up | Raise on malformed diffs; phase: prerequisites→skipped_starved, crash→error |

### Pattern
Silent JSON failure → empty success (same family as #31 ffuf parse)

### Tests
270+ offline expected

---

---

## CYCLE — 2026-10-15 evidence integrity & failure semantics

### Start
`9f4ff4e4e864fe008965b891eda7db0c8fee3149`

### Repairs
| PR | Defect | Fix |
|----|--------|-----|
| **#32** | #31 counted parse failures but `pipeline_state` stayed clean | `FFUF_PARSE_FAILURE` / `PARTIAL_FFUF_PARSE` / `DIFFS_GENERATED_PARTIAL_PARSE`; aggregate reports failures |
| **#33** | `smart_fuzzing.sh` mapped parse failure → phase `empty` | Map to phase `error` with parse_failures in detail |

### Evidence association
Synthetic tests: scheme match; host/path/port non-match; IP vs hostname distinct.

### Not claimed
Live behavior unverified. Many bare excepts in exports remain intentional per-section degrade.

---

---

## CYCLE — 2026-10-15 post-b567fd4 — resource bounds + association + soft-seed + ffuf visibility

### Starting HEAD
`b567fd44714b4f5594bf87a97195bb74808a5055`

### Ending HEAD
see git

### Merged
| PR | Change |
|----|--------|
| **#29** | Port-aware probe host\|path keys; `meta/resource_caps.json` + `live_enrichment_caps.json`; stronger offline cap tests |
| **#30** | `SOFT_SEED_HOST_CAP=500` on zero-live recovery path |
| **#31** | `ffuf_json_parse_failures` on smart-fuzzing metrics/outcome/ranking |

### Resource-bound verification (#17+#24)
- ASN_PORT_IP_CAP and NAABU_IP_CAP applied **before** naabu `-l` (source order verified)
- IP_LIVE_CAP on nonstd + port_urls enrichment paths
- scan_order hostname-before-IP preserved
- Truncation now observable in artifacts (resource_caps.json)
- Offline tests: below/above/empty/malformed IP extraction
- Live light verification still requires authorized target (not run)

### Pattern hunt notes
- Probe association: scheme-swap + port-aware keys (default ports share host\|path; non-default prefer host:port\|path)
- Soft-seed recovery was remaining amplification path for hostnames
- Silent ffuf JSON parse skip → counted
- Many bare `except: pass` remain in write_pipeline_exports (intentional degrade-per-section); critical UnboundLocal path already logged (#28)

### Tests
250+ expected after new suite

---

---

## CYCLE — 2026-10-15 — Cross-engine pattern hunt continuation (PRs #24–#27)

### Root-cause repairs
| PR | Pattern | Fix |
|----|---------|-----|
| **#24** | Resource amplification **before** consumer caps | Cap ASN IPs into naabu (`ASN_PORT_IP_CAP=200`, `NAABU_IP_CAP=500`); #162 had 28k ports.txt at source |
| **#25** | Exact-URL probe body match misses scheme variants | Index probe_results by scheme-swap + `host\|path` |
| **#26** | Nested `import urlparse` → UnboundLocalError | Module-level import only; restored HISTORICAL∩JS relationships |
| **#27** | Same nested-import risk in hunter_queue_builder | Cleaned nested urlparse imports |

### Regression
- `tests/test_naabu_asn_ip_cap.py`, `tests/test_probe_url_index_aliases.py`
- relationship cross-engine test green again after #26

### Pattern search notes
- IP pollution chain: asn_ips → naabu → ports.txt → live.txt (both ends now capped)
- Contract drift: tech/technologies dual-write already on main
- Silent failure: UnboundLocal swallowed by bare `except` in relationship block

---

---

## CYCLE — 2026-10-15 — Session continuous execution (PRs #17–#22)

### Code fixes merged to main
| PR | Fix | Evidence |
|----|-----|----------|
| #17 | Cap pure-IP port→live (`IP_LIVE_CAP=200`); hostname-first scan_order; tech hostname input | #162: 28630 IP ports → 28734 live URLs |
| #18 | Dual-write `tech`+`technologies`; wordpress jq both keys | curl_tech wrote technologies only |
| #19 | `top_tech()` reads both keys | AI triage missed technologies |
| #20 | `live_hostname_urls` / `live_ip_urls` export counts | Honest metrics |
| #21 | Nonstandard merge without process substitution | Portability |
| #22 | `engine_health.overall` enum OK/DEGRADED/BROKEN + `overall_display` | #162 was emoji HEALTHY |

### Closed without merge
- PR #1 legacy recon-pipeline
- PR #2 modular delete of zero-track-hunter.yml (unsafe)

### Tests
97+ in tests/; broader suites 241 when detection+smart-fuzz included

### Live verification still pending
Next authorized light run should show live.txt ≪ 28k and richer hostname-first tech coverage.

---

---

## CYCLE — 2026-10-15 — Continued: tech consumers + honest live counts (PRs #19, #20)

### Merged
- PR **#19** `853c425` — `top_tech()` reads `tech` and `technologies`
- PR **#20** — `live_hostname_urls` / `live_ip_urls` / `ip_port_candidates` in target_profile.counts

### Prior this session
- PR #17 IP-cap live enrichment
- PR #18 tech dual-write + wordpress jq
- Closed stale PR #1, #2

### Tests
Full suite green after merges.

---

---

## CYCLE — 2026-10-15 — IP live flood + tech field alias (PRs #17, #18)

### Defects fixed
1. **Unbounded pure-IP port enrichment** (#162: ports.txt 28630 → live.txt 28734)
   - PR **#17** merged `f43b79a` — `IP_LIVE_CAP=200`, hostname-first scan_order, tech probe hostname input
2. **tech vs technologies consumer mismatch** (wordpress jq only `.tech`)
   - PR **#18** merged `7ec7f0c` — dual-write + dual-key jq

### Housekeeping
- Closed stale PR **#2** (would delete zero-track-hunter.yml)
- Closed stale PR **#1** (legacy recon-pipeline paths)

### Tests
- **239 passed** after merges

### Status
Code on main; live re-verify of live.txt size pending next authorized light run.

---

---

## CYCLE — 2026-10-15 — Cap pure-IP port enrichment into live.txt (#162 evidence)

### Proven defect
- Run **#162** `ports.txt` = **28630** pure-IP lines; unbounded merge → `live.txt` **28734** IP URLs
- `scan_order.txt` mirrored the flood; tech/scanners deprioritized real hostnames
- `hostname_targets` (30) already filtered correctly; the bug was upstream live/scan_order pollution

### Fix
- `scripts/port_scan.sh`: hostname port URLs always promoted; pure-IP URLs capped (`IP_LIVE_CAP` default **200**); full IP inventory → `live/ip_port_candidates.txt`
- Non-standard port merge uses the same cap
- `scan_order`: interesting → hostnames → IPs
- `scripts/live_host_probing.sh`: tech probe input = hostname-first (max 200) + 180s budget; phase status reports hostnames vs ip_urls

### Offline proof on #162 ports.txt
- merged live size **286** (86 seed hostnames + 200 IP cap) vs **28734** unbounded (~100× reduction)

### Tests
- `tests/test_port_live_enrichment_cap.py` (new)
- hostname_targets + workflow integrity still green

### Status
**IMPLEMENTED** — live verification on next authorized light run (tech coverage + scan_order composition)

---

---

## CYCLE — 2026-10-15 — Close V2 §2 open diagnostics using #162 artifacts (no new scan)

### Evidence source
- Run **#162** `38611194554` · capital.com · SHA `8291408` · artifact `11923298068`

### §2.1 live/tech.json
- **Was:** empty / FTL from httpx `-v`+`-silent`
- **Now:** 4 NDJSON rows; 2 with `technologies` (`curl_tech_detect`); all `host_curl_fallback`
- **Verdict:** empty-file defect **CLOSED**. Coverage still sparse vs live_hosts≈86 → treat tech as PARTIAL

### §2.2 smart-fuzzing/response_diffs.json
- **Was:** empty on prior capital/datacamp; competing TLS vs autocalibration hypotheses
- **Now:** 30 diffs; metrics DIFFS_GENERATED; ffuf 6/30 hosts with matches; all `[ffuf-diag] exit=0`
- **Verdict:** TLS-death hypothesis **rejected** for this run; autocalibration/WAF filtering **consistent**. `-s` already restored

### Docs
- `docs/V2_ROADMAP.md` §2 rewritten to CLOSED with metrics
- `.agent/PROJECT_STATE.md` reconciled to HEAD `a417877` + §2 closed

### Tests
- Full suite re-run this cycle before commit (see commit message)

### Status
**IMPLEMENTED_AND_VERIFIED** (evidence-based diagnostic closure; no code change required)

---

---

## CYCLE — 2026-10-15 — LIVE always-record E2E VERIFIED (#162 harvest)

### Run #162
- ID: `38611194554` · run_number 162 · capital.com light
- SHA: `829140882be63e62810c9c0d98a8474882974b49`
- Conclusion: **success** · job steps: 75 ok / 0 fail / 5 skip
- Results artifact: `11923298068` results-38611194554-162-capital.com

### probe_results.jsonl (always-record LIVE)
- **records=48** (PROBE_CAP hit exactly)
- schema: `bugbountyci.info_disclosure_probe.v1`
- families: backup=36, git=12
- status codes: 403=30, 502=8, 404=8, 301=2
- positive hit files (git/backup/config/dir/error): **still empty** (correct — no content match)
- phase detail: `probes=48` · overall **HEALTHY**
- redaction: no AKIA/ghp_/pat/BEGIN PRIVATE/password= in artifact

### Classifier on live bodies (offline re-run of production classifier)
- SPA_CATCHALL **39** · INCONCLUSIVE 6 · MALFORMED 2 · EMPTY_BODY 1
- **CONTENT_SUPPORTED = 0** (no false positive confirmation)
- info_disclosure observations from path positives: **0** (consistent)

### Contract matrix update
configured→invoked→executed→persisted→classified: **LIVE VERIFIED** on #162

### Status
**IMPLEMENTED_AND_VERIFIED** for always-record evidence loop (offline + live #162).
Historical #147–#151 remain evidence of pre-fix EMPTY emitter only.

---

---

## CYCLE — 2026-10-14 — Five-run artifact harvest + offline always-record contract

### Historical runs inspected (SHA `ea7fa9a8` — pre always-record)
| Run | ID | Target | Artifact ID | probe_results.jsonl | positive hit files | info_disclosure phase |
|-----|-----|--------|-------------|---------------------|--------------------|------------------------|
| #147 | 38477459929 | capital.com | 11860203793 | **0 bytes / probes=0** | all empty | ok elapsed=157s |
| #148 | 38477466485 | superdrug.com | 11860651820 | **0 bytes / probes=0** | all empty | ok |
| #149 | 38477472763 | app.aikido.dev | 11858648080 | **0 bytes / probes=0** | all empty | ok |
| #150 | 38477479642 | nuva.finance | 11858623287 | **0 bytes / probes=0** | all empty | ok |
| #151 | 38477486191 | datacamp.com | 11860557472 | **0 bytes / probes=0** | all empty | ok |

Artifacts **not expired**; downloaded and inventoried.

**Interpretation:** EMPTY probe_results is the **positive-only emitter** contract on `ea7fa9a8`, not proof that live probes failed. Positive path files empty = no content matches. Historical/representation/github_recon produced real outputs (e.g. capital hist validated=40; datacamp representation OBSERVED_DIFFERENTIAL=16). Observations are LEAD/SIGNAL only — **no CONFIRMED vulnerability claims** from these artifacts.

### Post-fix live validation
- Run **#162** / `38611194554` on tip `8291408` (always-record) — **still in_progress** at harvest time (Subdomain Takeover Check; 0 failures so far; **0 artifacts yet**)
- Do not confuse with older failed runs; do not launch replacement campaign

### Offline always-record → classify contract (this cycle)
Synthetic bodies exercised:
- git HEAD → **CONTENT_SUPPORTED**
- SPA shell → **SPA_CATCHALL**
- Cloudflare deny → **WAF_CHALLENGE**
- Schema `bugbountyci.info_disclosure_probe.v1`; redaction held

### Workflow integrity on main
- size 351118; integrity tests OK; no placeholder

### Status
**COMPLETE_WITH_EXTERNAL_BLOCKERS** — independent offline + historical evidence closed; live always-record E2E blocked only on #162 completion/harvest.

---

---

## CYCLE — 2026-10-14 — Regression guards + offline suite green; live #152 still running

### Main tip
`46c67176a112112529665c0002748297bcdf833f`

### Added
- `tests/test_workflow_integrity.py` — size ≥100KB, always-record markers, no SEE_FILE placeholder, YAML structure
- ResourceWarning cleanup in record_probe unit tests

### Offline suite
- **60 tests OK** (56 prior + 4 integrity)

### Live #152
- Run `38611194554` still **in_progress** on workflow SHA `8291408` (subdomain enum at last poll)
- Always-record **live E2E remains UNVERIFIED** until harvest of probe_results.jsonl

### Notion FCC
- Inserted P0 merge + #152 status block at top of Fix Control Center

### Boundaries unchanged
dorking_engine IMPLEMENTED_NOT_INVOKED · SI→Hunter OFF

### Status
**READY_WORK_EXHAUSTED_WITH_EXTERNAL_BLOCKER** for always-record live harvest only (run duration). All independent P0/P1 offline work complete.

---

---

## CYCLE — 2026-10-14 — P0 MERGED to main + live #152 dispatched

### Merge
- PR #16 squash-merged → main `829140882be63e62810c9c0d98a8474882974b49`
- zero-track-hunter.yml size **351118** (was 40-byte placeholder)
- always-record PROBE_CAP=48 + payload self-heal parts present

### Offline
- Full unittest suite: **56 OK**
- ResourceWarning cleanup in `tests/test_record_info_disclosure_probe.py` (this commit)

### Live
- Run **38611194554** (#152) capital.com light on `8291408` — in_progress at dispatch
- Harvest when complete: probe_results.jsonl record count, schema, redaction, dispositions

### State docs
- `.agent/PROJECT_STATE.md` updated on main `5971c5d`

### Status
CONTINUE — awaiting #152 harvest for always-record live proof.

---

---

## CYCLE — 2026-10-14 — P0 workflow integrity restore + always-record probes

### Root cause
- `main` @ `81c6966311e4a5c7bf16f869be8c6de7693e57c9` had `.github/workflows/zero-track-hunter.yml` reduced to **40 bytes** (`SEE_FILE_TOO_LARGE_USE_PUSH_OR_SELF_HEAL`) after a truncated Contents-API write.
- Prior runs #147–#151 completed with info-disclosure phase success but `probe_results.jsonl` EMPTY (positive-only emitter) — body classifier never received live SPA/AUTH/WAF samples.

### Repair (branch, not main)
- Branch: `fix/restore-wf-payload-assemble`
- Tip SHA: `e08c99718233221e09122f46fd39692d38d5a350`
- PR: https://github.com/Tawffik/BugBountyCI/pull/16
- Restored workflow size **351118 bytes**
- `record_probe()` after every non-000 fixed-path curl; **PROBE_CAP=48**
- Payload recovery: `.github/workflows/_payload/part_0..6.b64` + `self-heal-zero-track.yml` + existing `scripts/assemble_workflow.py`
- Positive-hit files and EMPTY contract unchanged

### Offline verification (executed)
- YAML parse: OK
- `python3 -m unittest` record + body classifier + github_recon benchmarks: **OK**
  - record_info_disclosure_probe tests OK
  - benchmark_body_classifier OK
  - benchmark_github_recon_info_disclosure: positives 5/5, hard_neg 5/5, CONFIRMED violations 0

### Explicit non-claims
- **Not merged to main** — PR #16 open; main still 40-byte placeholder until merge
- **No new live run** on restored SHA yet (requires merge or dispatch from branch)
- Live always-record E2E remains UNVERIFIED until one light authorized run after merge

### Status
CONTINUE — P0 restore on branch + PR; await merge for main integrity; then one light live verification for probe_results bodies.

---

---

## CYCLE — 2026-10-14 — Multi-target live campaign (5 runs)

### #146 E2E harvest (PR #15 tip `dcf4955b`)
- probe_results.jsonl **exists**, size 0 (no fixed-path content matches on capital.com) → EMPTY contract held
- historical: prefer-https on tip — check schemes in validations
- health: HEALTHY

### Live batch (tip `ea7fa9a8`)
| Run | Target | ID |
|-----|--------|-----|
| #147 | capital.com | 38477459929 |
| #148 | superdrug.com | 38477466485 |
| #149 | app.aikido.dev | 38477472763 |
| #150 | nuva.finance | 38477479642 |
| #151 | datacamp.com | 38477486191 |

Mode: light · enable_git_exposure · authorized_open_scan. Targets historically used in this repo.

### Status
CONTINUE — monitor/harvest; fix regressions only with evidence.

---

---

## CYCLE — 2026-10-11 — Live probe_results.jsonl emitter (PR #15)

### Verified baseline
- HEAD before: `30fdbea4` · PR #14 body classifier present
- #145 on `56ec797` predates this change — not used as evidence

### Implementation
- `scripts/record_info_disclosure_probe.py` — redacted/truncated JSONL records
- Workflow emits `info_disclosure/probe_results.jsonl` on real probe hits
- File always created (empty when zero hits)
- Downstream: existing classifier → observations → Hunter (SPA not INTERESTING)

### Offline tests
- `python3 -m unittest tests.test_record_info_disclosure_probe` → **6 OK**
- Integration: recorder→export→Hunter — secrets redacted; CONTENT_SUPPORTED vs SPA_CATCHALL correct

### E2E
- **#146** `38106058796` capital.com light on tip `dcf4955b` — **in_progress**
- Harvest when complete: verify probe_results.jsonl schema, redaction, classifier dispositions
- Do **not** claim live verification until harvest

### Boundaries
dorking_engine IMPLEMENTED_NOT_INVOKED · SI→Hunter OFF

### Status
CONTINUE

---

---

## CYCLE — 2026-10-11 — Fixed-path response-body classifier (PR #14)

### Verified baseline
- PR #12 `6d7cf77` · PR #13 `c959931` on ancestry
- #145 completed on `56ec797` — **not** used as tip verification

### Implementation
- `scripts/classify_info_disclosure_body.py` — conservative dispositions
- Export + Hunter consume optional `info_disclosure/probe_results.jsonl`
- Without body → **PATH_LEAD** only (never CONFIRMED)
- SPA/WAF/AUTH/PLACEHOLDER → not INTERESTING in Hunter

### Benchmark executed
```
python3 -m unittest tests.test_benchmark_body_classifier tests.test_benchmark_github_recon_info_disclosure
# 13 tests OK
```
Body unit: positives CONTENT_SUPPORTED · SPA/WAF/AUTH/PLACEHOLDER rejected · PATH_LEAD never CONFIRMED

### Limitation (honest)
Live workflow still discards curl bodies after path checks — production tips without `probe_results.jsonl` remain PATH_LEAD. Emitter into jsonl is the next integration slice.

### Status
CONTINUE

---

---

## CYCLE — 2026-10-11 — Independent benchmark GitHub recon + fixed-path (PR #13)

### Baseline verified
- PR #12 merge `6d7cf77` on main (consumption path)
- HEAD before this cycle included PR #12 docs tip
- **#145** `38087135904` **completed success** on `56ec797` (preserved; results **not** attributed to post-#12 code)

### Benchmark executed
Command: `python3 tests/test_benchmark_github_recon_info_disclosure.py`

| Metric | Result |
|--------|--------|
| Positives detected | **5/5** |
| Hard negatives rejected | **5/5** (after fix) |
| CONFIRMED violations | **0** |
| Failure NOT_RUN | **PASS** |
| Hunter fixed-path delivery | **3/3** INTERESTING |
| Schema observation.v1 | **PASS** |

### Demonstrated defect → fix
Hard negatives (docs/, YOUR_API_KEY_HERE, robots.txt) were promoted to LEAD observations.
**Fix:** `_github_recon_line_is_hard_negative` + line dedupe in `write_pipeline_exports.py`.

### Files
- `scripts/write_pipeline_exports.py`
- `tests/test_benchmark_github_recon_info_disclosure.py`
- `tests/fixtures/benchmark_info_disclosure/**`

### Explicit non-claims
- Not production FP/recall
- Not live-provider verification
- dorking_engine still IMPLEMENTED_NOT_INVOKED
- SI→Hunter still OFF

### Status
CONTINUE — controlled-fixture benchmark **VERIFIED**; live tip still needs a post-#13 run for field proof.

---

---

## CYCLE — 2026-10-11 — Directive: Info-Disclosure + GitHub recon consumption (PR #12)

### Reconcile
- HEAD before: `67e649d9` · after merge tip includes PR #12
- #145 still in_progress on `56ec797` (do not cancel)

### Capability findings
| Capability | State |
|------------|--------|
| `docs/dorking_engine.py` | **IMPLEMENTED_NOT_INVOKED** (Zero Track uses inline GitHub code search) |
| Workflow GitHub recon | EXECUTED (when GITHUB_TOKEN) → `js/github_recon*.txt` |
| Fixed-path info disclosure | EXECUTED → `info_disclosure/*.txt` |
| Prior gap | **OUTPUT_NOT_CONSUMED** by observation.v1 / structured hunter |

### Fix PR #12
- Observations for git/backup/config/dir/error + github_recon
- `meta/github_recon_summary.json` + phases.github_recon patch
- Hunter INTERESTING seeds for fixed-path hits
- Offline test: observations engines include info_disclosure_git + github_code_search

### SI 115
Already closed on #141 (14+101=115). SI→Hunter remains OFF.

### Not done this cycle
- Invoke full dorking_engine (Google/Bing/SerpAPI)
- Independent positive/negative benchmark suite (§6)
- Multi-profile live validation beyond #145
- SI→Hunter promotion

### Status
CONTINUE

---

---

## CYCLE — 2026-10-10 — Alignment checkpoint (repo ↔ ledger ↔ Notion)

### Verified at write
- **main HEAD:** `a6d805bf54418dd7db3486162a78692e5a8478a5`
- **PRs merged this session:** #3 #4 #5 #6 #7 #8 #9 #10 #11 (all closed/merged)
- **No open feature PRs** for this workstream
- **#145:** `38087135904` in_progress · capital.com light · SHA `56ec797` · ~Info Disclosure (step 31/79) · not cancelled

### Source agreement
| Source | State |
|--------|--------|
| GitHub main | tip includes PR #3–#11 + docs |
| ENGINEERING_LEDGER | cycles for harvest, Phase 2, Notion families, this checkpoint |
| PROJECT_STATE | same HEAD + PR table + #145 |
| Notion FCC top | PR #3–#11 listed; CONTINUE |

### Drift corrected
- Older FCC/ledger lines that said #144 in_progress are historical only
- SI 115≠114 was closed (14+101=115 on #141)
- #145 progress updated beyond subdomain enum

### Status
**CONTINUE** — not PROJECT_COMPLETE. Next live action: harvest #145 when finished.

---

---

## CYCLE — 2026-10-10 — Notion FCC families → PR #11

### Notion high-value directions executed
1. Historical/info-disclosure — #3–#5
2. Cross-engine — #6
3. Phase 2 observations — #7–#8
4. API/object depth light — #9 + **#11** (LEAD × id-like param annotation)
5. Harvest operator noise — #10

### PR #11
`annotate_leads_with_object_params` — does not claim IDOR; research context only.

### Notion FCC updated
Session block lists PR #3–#11 + still-open honest list.

### Status
CONTINUE

---

---

## CYCLE — 2026-10-10 — Two-week harvest → delta noise fix (PR #10)

### Harvest (artifacts, no wait on #145)
- #144 capital: hist 40/40 REDIRECTED, validation_url http-heavy
- #143 superdrug: hist REDIR/BLOCKED; delta 741 interesting hosts IP-heavy
- #141/#140/#139: same scheme-only historical pattern

### Implemented from harvest
- **PR #10** Hunter delta prefers hostnames; suppress pure-IP lines in operator view
- Prior same-day: prefer-https, path-priority, observations Phase 2, HIST∩JS boost

### Doc
`docs/HARVEST_2WEEK_2026-10.md`

### Status
CONTINUE — #145 still for live prefer-https proof only.

---

---

## CYCLE — 2026-10-10 — Phase 2 observation completeness + G-depth seed

### Merged
- **PR #8** detection LEAD/HIGH_SIGNAL + id-like params → `meta/observations.jsonl`
- **PR #9** id-like params → Hunter RESEARCH_CONTEXT (auth/object depth seed; not IDOR)

### Prior same-day merges (aligned)
#3 prefer-https · #4 path priority · #5 dry-run budget · #6 HIST∩JS corroboration · #7 hist/rep observations

### Live
#145 still in_progress on dispatch SHA `56ec797` — harvest when complete for prefer-https live proof.

### Notion alignment target
Fix Control Center + PROJECT_STATE + this ledger should agree: CONTINUE, not PROJECT_COMPLETE.

### Status
CONTINUE

---

---

## CYCLE — 2026-10-10 — Autonomous loop: dry-run budget + SI accounting closed

### Live #145
Still **in_progress** `38087135904` capital.com light @ `56ec797` (subdomain enum at last poll). Not cancelled.

### PR #5 merged
`fix(historical): dry-run budget accounting` — dry-run now decrements budget like live selection slots; `validated_substantive` remains HTTP-only.

### SI bookkeeping (Notion 115≠114) — CLOSED from #141 artifacts
Artifact `results-37875044705-141-capital.com`:
- `secret_candidates_si4.json`: raw_total=**115**, candidates retained=**14**, suppressed_count=**101**
- `secret_suppressed.jsonl` lines=**101**
- Equation: **14 + 101 = 115** (hard_negative_or_noise_dropped aliases the same 101 suppressed)
- Prior "114" discrepancy was double-counting confusion, not a missing observation
- SI→Hunter remains OFF (by design)

### PRs this session
#3 prefer-https · #4 path-priority · #5 dry-run budget

### Status
CONTINUE — awaiting #145 harvest for prefer-https live proof.

---

---

## CYCLE — 2026-10-10 — Live verify #145 + path-priority budget (PR #4)

### Live verify dispatched
- Run **#145** / `38087135904`
- Target: capital.com · mode: **light**
- SHA at dispatch: `56ec797` (includes prefer-https PR #3; **does not** include path-priority PR #4)
- authorized_open_scan=true · discord=false · waf_bypass=false
- Purpose: live-verify prefer-https validation_url scheme + tip health features

### Path priority (PR #4) merged after #145 start
- Merge: `d0baef6` — sort HISTORICAL_PATH_CURRENT_HOST by validation_priority before budget
- API/admin/graphql preferred over marketing/locale pages
- Offline tests OK; **not** in #145 SHA (next run will include)

### Offline suite this session
- test_historical_validation EXIT 0
- test_hostname_targets, test_engine_health_flags, test_phase_enrichment, test_ai_health_severity, test_representation_differential EXIT 0

### Still pending
- Harvest #145 when complete
- Notion FCC partially updated
- Path-priority live evidence on a post-PR#4 SHA

### Status
CONTINUE — #145 in progress; campaign not PROJECT_COMPLETE.

---

---

## CYCLE — 2026-10-10 — Historical prefer-https MERGED (PR #3)

### Decision
Merge readiness audit: **READY**. Owner execution: merge completed.

### Merge
- Branch: `fix/historical-prefer-https-validation` @ `cfc9dc5`
- PR: https://github.com/Tawffik/BugBountyCI/pull/3
- Merge commit: `6b4be4d7598e7ceaca2c8bd29e73e3793a6617b4`
- Files: `scripts/validate_historical_pivots.py`, `tests/test_historical_validation.py` only

### What changed
- Prefer HTTPS for historical validation URLs when surface observed HTTPS for the host
- HTTP fallback when no HTTPS evidence
- Summary counters `scheme_only_skipped` + `validated_substantive` (documented semantics)
- `is_scheme_only_redirect` helper present for tests; Hunter retains its own filter (unchanged)

### Verification completed before merge
- Focused tests EXIT 0
- Offline dry-run replay of #144 artifact: validation_url schemes http→**https**
- No live HTTP requests during review

### #144 correction (stale ledger text)
Run `37961580167` capital.com on `3ed22d8`: **completed success** (not in_progress).
Artifact evidence: 40 REDIRECTED / 63 NOT_RUN; validation URLs mostly http — root cause of this fix.

### Still pending (not claimed)
- Live verify on post-merge main (authorized light capital.com or approved target)
- Phase enrichment + AI→DEGRADED still offline-only relative to tip live
- Notion Fix Control Center still needs human/page update (not done in this cycle)

### Status
**Historical prefer-https: MERGED.** Campaign: **CONTINUE.** Not PROJECT_COMPLETE.

---

---

## CYCLE — 2026-10-09 — G-live-1 mid-gate: #143 harvest + #144 still active

### Current main HEAD
`dd2efa5` — **ledger-only** (docs restore). Code tip for G-live-1 remains `c1d752e` (phase enrichment).  
Ledger-only commits do not change runtime behavior.

### SHA map (what each run can prove)

| Commit | Content | In #143 (`6ac4433`)? | In #144 (`3ed22d8`)? | In code tip `c1d752e`? |
|--------|---------|----------------------|---------------------|------------------------|
| `cc51e84` | hostname_targets | No | **Yes** | Yes |
| `3ed22d8` | flags → engine_health | No | **Yes** | Yes |
| `cc311e3` | AI-only → DEGRADED + SA soft budget | No | **No** | Yes |
| `c1d752e` | phase enrichment from summaries | No | **No** | Yes |

### Run #143 — COMPLETED (harvested)

| Field | Value |
|-------|--------|
| ID | `37939620457` |
| Target | Superdrug.com |
| SHA | `6ac4433593d093021f23728c23249bb8d6d770e9` |
| Conclusion | **success** (completed 2026-10-09T17:52:22Z) |
| Artifacts | `results-37939620457-143-superdrug.com` (id `11634731735`), toolchain |

**What #143 proves (live artifacts):**
- Pipeline completed end-to-end; overall `🟢 HEALTHY`
- Summaries present: `info_disclosure/historical_validation_summary.json` (validated=40, not_run=354), `representation_summary.json` (pairs_run=25), `historical_pivot_summary.json` (total=500)
- Phase files exist for arjun/ssrf/AC/etc.; **no** phase files for historical_validation / representation_differential / historical_pivot
- `engine_health.phases` omits those three despite summaries → **live confirmation of G-obs-1 gap** (fixed only in `c1d752e`)
- `engine_health.flags=[]` while `pipeline_health.md` has `## Flags` (AI provider note) → **live confirmation of empty-flags bug** (fixed in `3ed22d8`)
- **No** `live/hostname_targets.txt` (expected: pre-`cc51e84`); `expensive_targets.txt` present (32 lines)
- AI providers worked this run (OpenRouter free) — does not exercise AI-total-failure path
- Nuclei phase `NOT_RUN` / VulnRadar ownership held

**What #143 does NOT prove:** hostname_targets consumption, flags propagation into engine_health, AI-only DEGRADED severity, phase enrichment on tip.

### Run #144 — STILL ACTIVE (do not cancel; do not start concurrent)

| Field | Value |
|-------|--------|
| ID | `37961580167` |
| Target | capital.com |
| SHA | `3ed22d89eda9ce0098909bf81c9f3c47be98909e` |
| Status | **in_progress** — step 42 `API Discovery` (as of harvest) |
| Started | 2026-10-09T16:46:56Z |

When #144 finishes it can partially validate **hostname_targets + flags** only. It **cannot** close full G-live-1 (missing `cc311e3` + `c1d752e`).

### Policy this cycle
- No new workflow dispatch while #144 is active.
- No cancel of #144 without operator cost review.
- No Notion / scanners / protected-contract edits.

### G-live-1 status
**OPEN** — offline PASS; #143 is negative-control evidence for the gaps; full tip live still pending after #144 finishes + one light run on `c1d752e` (or later) with authorized target.

---

---

## CYCLE — 2026-10-09 — G-live-1 verification gate (offline PASS; live BLOCKED)

### HEAD re-check
- SHA: `c1d752e8ec8c499f696a03ab3b29f90793547cba` (unchanged)
- Completed runs on this exact SHA: **0** (API `head_sha` filter)

### Active runs (non-HEAD; not usable for this gate)
| Run | ID | Target (job title) | SHA | Status |
|-----|-----|--------------------|-----|--------|
| #144 | 37961580167 | capital.com | `3ed22d8` | in_progress (job started 16:47Z; no completion) |
| #143 | 37939620457 | Superdrug.com | `6ac4433` | in_progress (job started 13:49Z; no completion) |

Do not cancel without operator cost review. Neither SHA is tip; neither verifies G-live-1.

### Offline verification (executed this session against tip code)

| Criterion | Result | Evidence class |
|-----------|--------|----------------|
| engine_health.flags from pipeline_health.md | **PASS** | unit + write_pipeline_exports dry-run: flags list populated |
| historical/representation/pivot phase enrichment | **PASS** | test_phase_enrichment + dry-run: phases keys present with detail |
| AI total-failure severity | **PASS** (code) | workflow emits ⚠️ AI flag; verdict uses red→BROKEN / warn→DEGRADED; unit classify |
| hostname_targets generation + consumption | **PASS** (code) | script + unit filter; workflow consumers prefer `live/hostname_targets.txt` |
| Hunter Queue / SI quarantine / recon_export.v1 | **PASS** (no regression introduced) | no changes this gate; prior #141 live remains authoritative |

### Live verification
**BLOCKED** — external gates:
1. No finished workflow run on `c1d752e`.
2. No operator-supplied authorized target for a new dispatch (scope fail-closed; historical capital/superdrug use is not re-authorization).
3. In-progress #143/#144 cannot substitute (wrong SHA).

### Acceptance criteria scorecard
1. Workflow concludes on HEAD — **BLOCKED**
2. engine_health flags + enriched phases when summaries exist — **PASS offline**; live **BLOCKED**
3. Expensive stages use hostname_targets — **PASS code**; live **BLOCKED**
4. AI-only failure → DEGRADED — **PASS code**; live **BLOCKED**
5. Hunter / recon_export / SI contracts unchanged — **PASS** (no edit)
6. Diff vs #141/#142 documented — **this entry**

### Status
**G-live-1: OFFLINE COMPLETE; LIVE PENDING operator target + dispatch.**  
Project remains **CONTINUE** — not PROJECT_COMPLETE.

---

---

## CYCLE — 2026-10-09 — Whole-system audit + phase enrichment

See `docs/WHOLE_SYSTEM_CAPABILITY_AUDIT_2026-10-09.md`.

### Implemented
`write_pipeline_exports.py` enriches `engine_health.phases` from:
- historical_validation_summary.json
- representation_summary.json
- historical_pivot_summary.json
when dedicated phase files are missing (proven gap on #141).

### Tests
test_phase_enrichment_from_summaries.py + prior health tests.

### Not done
Live verify on HEAD (#144 tracks 3ed22d8 only). AI credentials external.

---

## CYCLE — 2026-10-09 — AI failure severity + Security Analysis soft budget

### Plan / Notion alignment
Fix Control Center: CONTINUE; do not block whole project on #144; maximize truthful
signal vs false BROKEN; timeout root class already identified for Security Analysis.

### Evidence (#142)
Funnel stages healthy but Overall=BROKEN solely because every AI provider failed.

### Changes
1. AI total-failure flag: red to warn so verdict becomes DEGRADED, not BROKEN
2. Security Analysis: soft deadline 1080s with per-host budget breaks

### Tests
test_ai_health_severity.py and prior health/hostname tests

### Live
Independent of #144; applies on next health-report execution.

---

## CYCLE — 2026-10-09 — engine_health.flags empty while overall BROKEN (#142)

### Evidence
- #142 capital.com SHA `6ac4433` success
- `pipeline_health.md` Overall=BROKEN with flag: all AI providers failed
- `engine_health.json` overall=BROKEN but **flags=[]** (machine consumers saw no reason)
- Arjun recovered to OK params=8; nuclei NOT_RUN; hostname_targets absent (pre-cc51e84)

### Fix
1. `write_pipeline_exports.py` parses `## Flags` from pipeline_health.md into engine_health.flags
2. Remove `nuclei` from required-tools missing check (Zero Track intentionally NOT_RUN / VulnRadar)

### Verification
- Offline replay of #142 pipeline_health → flags_n=1 AI provider text
- unit: test_engine_health_flags_from_md.py

---

## CYCLE — 2026-10-09 — Full-system audit document

See `docs/FULL_SYSTEM_AUDIT_2026-10-09.md`.

Baseline live: #141 on `6ac4433`. HEAD `cc51e84` adds workflow-wide hostname_targets.
#142/#143 still in progress on `6ac4433` — not a verify of HEAD.
Status: **CONTINUE**.

---

## CYCLE — 2026-10-09 — Root fix: hostname_targets for entire workflow

### Root cause (workflow-wide)
`expensive_targets` / `live.txt` mix pure IPs + scheme duplicates. Any step that
does host×path×proxychains over that list can burn its full GHA timeout
(proven: Info-disclosure #142/#143 = 1681s).

### Systemic fix
1. `scripts/hostname_targets.py` — unique `https://hostname`, skip pure IPs
2. `scripts/port_scan.sh` writes `live/hostname_targets.txt` (limit 30) after ranking/seeds
3. All expensive HTTP consumers prefer `hostname_targets.txt` first:
   Cariddi, Arjun, Corsy, CRLF, Info-disclosure, Fuzz, API Discovery, Security Analysis,
   AI Infra, Nikto, WAF, Screenshots, url_collection (katana/hak/gospider/html/seed), smart_fuzzing

### Status
IMPLEMENTED + unit tests. LIVE on next full run after this commit.
IP lists remain in live.txt for port/origin work — not deleted.

---

## CYCLE — 2026-10-09 — Information Disclosure timeout waste (#142/#143)

### Case study
- Runs **#142 capital.com** and **#143 superdrug.com** (SHA `6ac4433`)
- Step `Information Disclosure Scan` completed in **1681s ≈ 28.0 min** — exact prior `timeout-minutes: 28` budget
- Cause: nested loops over **full** `expensive_targets.txt` (http+https + many IP:port) × git paths × backup ext×path matrix × **proxychains on every request**
- Result: phase burns almost entire GHA step budget; downstream phases wait; signal density low vs cost

### Fix
- Unique `https://hostname` only (cap **10**), skip pure IPs
- DIRECT curl first; Tor only if DIRECT returns 000
- Reduced backup path list (high-signal only)
- Soft deadline **1200s** inside step + `timeout-minutes: 24`
- Phase file `meta/phases/information_disclosure.json` with ok/PARTIAL + elapsed

### Status
IMPLEMENTED on tip. LIVE on next authorized run after this commit (current #142/#143 still on old step).

---

## CYCLE — 2026-10-09 — Arjun PARTIAL root cause (#141)

### Evidence (#141 / 6ac4433)
- phase=PARTIAL params=1; logs: 6× AttributeError `dict has no status_code`
- Input: first 30 of `expensive_targets.txt` = http+https hostname duplicates + many `IP:port`
- Tor retry after empty DIRECT amplified upstream Arjun crash (#108 pattern)

### Fix (this commit)
- Filter to unique `https://hostname/` only; skip pure IPs; cap 15
- **No Tor retry** for Arjun (known request-as-dict crash under proxychains)
- Offline: #141 expensive_targets → 6 hostname targets (api/app/capital/onlinedoctor/photo/www)
- Unit: `tests/test_arjun_target_filter.py`

### Status
IMPLEMENTED + OFFLINE VERIFIED filter. LIVE verification of cleaner phase status requires a future authorized run (do not re-prove closed 6ac4433 gates).

---

## CYCLE — 2026-10-09 — LIVE UNIFIED VERIFICATION #141

### Run
- **#141** / `37875044705`
- **Target:** capital.com (light, authorized_open_scan)
- **SHA:** `6ac4433`
- **Conclusion:** success

### Acceptance criteria — all met on ONE revision

| Criterion | Expected | Actual |
|-----------|----------|--------|
| Nuclei bulk | NOT_RUN / MOVED_TO_VULNRADAR | phase status=NOT_RUN; skipped.txt=MOVED_TO_VULNRADAR; **not** in health flags |
| Hosts export | populated + IP-capped | hosts_modeled=**245** (204 LIVE_IP + 41 VERIFIED); was 14378 on #139 |
| URLs export | populated | urls_modeled=**227** |
| Hunter post-export | RESEARCH_CONTEXT > 0 | **RC=13** (relationship_cross_engine) |
| Scheme-pair dedupe | single SSRF HIGH_SIGNAL | **HIGH_SIGNAL=1** (https only); was 2 on #139 |
| SI → Hunter OFF | SI not in hunter engines | SI candidates present; engines: ssrf, AC, linkfinder, smart-fuzz, relationship only |
| SI preservation | candidates + suppressed | secret_candidates present; suppressed=**101** |
| Health honesty | no fake clean Nuclei | overall DEGRADED — **only** Arjun PARTIAL flag |

### Hunter snapshot (#141)
- HIGH_SIGNAL: 1 (ssrf-v1 https)
- LEAD: 7 (access-control-v1)
- INTERESTING: 27 (linkfinder 25 + smart-fuzz 2)
- RESEARCH_CONTEXT: 13

### Memory hygiene
- Root `ENGINEERING_LEDGER.md` is a **redirect only** → this file is canonical.
- Notion Fix Control Center / Autonomous Engine pages must cite HEAD `6ac4433` and #141 — not stale `a72698b` / #133-only state.
- SI counts are **per-run**: do not mix #134 (115 raw) with #141 (14 candidates / 101 suppressed).

### Status of this slice
**LIVE CLOSED** for the 6ac4433 verification gate.

### Still not PROJECT_COMPLETE
Higher-value READY work may remain (e.g. Arjun reliability, API/auth relationship depth, VulnRadar ownership outside this repo). Infinite loop continues via dependency sweep — not by reopening closed gates.

---

## CYCLE — 2026-10-09 — Post-#139/#140 project reconciliation

### HEAD at reconciliation
`a27fd88` (after this cycle: scheme-pair dedupe commit follows)

### Verified against artifacts (not assumptions)

| Capability | Evidence | Status |
|------------|----------|--------|
| Hunter after export | Workflow order export→hunter_queue_builder; #139 RC=13; #140 RC=40 | LIVE on c49fbd0/df3be1c |
| RESEARCH_CONTEXT not vuln | builder text "Not a vulnerability — research context only" | CODE + ARTIFACT |
| hosts/urls export | #139 hosts.jsonl+urls.jsonl populated (urlparse fix c49fbd0) | LIVE |
| IP host cap 200 | 2995a26 after #139 SHA — **not** in #139 (14378 hosts); in code for next runs | CODE |
| SI preserved, SI→Hunter OFF | #139: 14 candidates + 101 suppressed; hunter engines exclude SI | LIVE |
| Nuclei bulk removed | a27fd88 NOT_RUN/MOVED_TO_VULNRADAR | CODE (live pending on this SHA) |
| Protected contracts | 111 detection tests pass | OFFLINE |

### Data quality notes
- #139 SSRF HIGH_SIGNAL duplicated http+https same differential → scheme-pair dedupe added.
- RESEARCH_CONTEXT on capital/aikido is relationship-backed, not vulnerability claims.
- Nuclei 0 findings + PARTIAL remains non-clean; ownership → VulnRadar.

### Highest-value next after this fix
Live light run on current HEAD to prove nuclei NOT_RUN phase + IP-capped hosts + RC in one revision.

---

## CYCLE — 2026-10-09 — Nuclei + Subdomain Monitor → VulnRadar

### Decision
Bulk Nuclei inside Zero Track produced months of `matched=0`, ~45% errors, timeout mid-scan.
Subdomain Monitor (`01.yml`) is a separate continuous baseline job — better owned with CVE-scoped nuclei.

### Actions
1. **Zero Track**: `Nuclei Vulnerability Scan` step replaced with `NOT_RUN` / `MOVED_TO_VULNRADAR` (no bulk `-severity critical,high` campaign).
2. **01.yml**: marked DEPRECATED — migrate to VulnRadar `pipeline/monitor` + planned `vulnradar-monitor.yml`.
3. Takeover-tagged nuclei one-liner (if any) may remain; full campaign does not.

### Owner
Tawffik/VulnRadar — CVE `nuclei -id` + subdomain baseline monitor.

### Honesty
`findings=0` from bulk nuclei was never a clean-target claim; phase is now explicit NOT_RUN external track.

---

## CYCLE — 2026-10-09 — Evidence-based step timeouts (full cycle)

### Problem
Live #139/#140: multiple steps `conclusion=success` but duration ≈ timeout → work **truncated**, not complete.

### Evidence
| Step | Hit | Old limit |
|---|---|---|
| Info Disclosure | 16.2m | 16m |
| AI Infrastructure | 12.0m | 12m |
| Extended Recon | 7.9m | 8m |
| API Discovery | 10.0m | 10m |
| Security Analysis | 10.0m | 10m |
| Nuclei | 40.2m | 40m |
| JS Analysis (#140) | 12.2m | 12m |
| Source Map (#140) | 10.2m | 10m |
| AI Phase 1 | risk | 5m |

### Change (full-cycle budget, not infinite)
JS Analysis 12→20, Targeted 18→25, InfoDisc 16→28, SourceMap 10→18,
AI Infra 12→20, Extended Recon 8→15, API 10→20, Security 10→20,
Nuclei 40→55, AI Phase1 5→15, Hunter 3→6, Hist validation 5→10,
RepDiff 5→10, Pipeline Health 3→8.

Job timeout remains 358m (public GHA bound).

### Applies to
New runs after this commit. #139/#140 already in flight keep old limits.

---

## CYCLE — 2026-10-08 — LIVE VERIFY path for 4ae2fc9 + hosts export fixes

### HEAD
`2995a26` (after `c49fbd0` hosts fix + IP cap)

### Ordering fix (4ae2fc9)
Hunter rebuild after exports — offline #136: RESEARCH_CONTEXT=9. **Live proof pending** on run **#139**.

### Export correctness
- `urlparse` UnboundLocalError fixed → hosts/urls populate
- IP LIVE hosts capped at 200; all VERIFIED kept → #136 replay hosts **259**

### Live runs
| Run | SHA | Status |
|---|---|---|
| #138 37824750766 | 4ae2fc9 | cancel requested (superseded) |
| **#139** 37825023152 | c49fbd0 | **in_progress** capital.com light — verifies RESEARCH_CONTEXT + hosts export |

### Not PROJECT_COMPLETE
Await #139 harvest: RESEARCH_CONTEXT>0 same-run, hosts_modeled>0, urls_modeled>0.

---

## CYCLE — 2026-10-08 — hosts/urls export UnboundLocalError (urlparse shadow)

### Symptom
#136/#137: `hosts_modeled=0`, `urls_modeled=0` despite live/verified and urls/all.txt present.

### Root cause
Local `from urllib.parse import urlparse` inside `main()` made `urlparse` a local for the whole function → early host/url loops raised UnboundLocalError (caught per-iteration → empty).

### Fix
Remove shadowed local import; use module-level `urlparse`.

### Replay #136 after fix
| Metric | Before | After |
|---|---:|---:|
| hosts.jsonl | 0 | **14375** |
| urls.jsonl | 0 | **209** |
| relationships | 622 | **1007** |

### Live
#138 capital.com light on `4ae2fc9` still running (pre-this-fix for hosts). Next live must include this fix.

---

## FORENSIC — Live #136 capital.com + #137 superdrug.com

### Runs
| Run | SHA | Target | Conclusion |
|---|---|---|---|
| **#136** `37723656028` | `0de17fc` | capital.com | success |
| **#137** `37729786191` | `c89f3e9` | superdrug.com | success |

### #136 capital.com (key numbers)
- Health: **DEGRADED** (Nuclei PARTIAL error_rate≈45.9%)
- Surface: resolved=84, verified=97, urls=209, endpoints_modeled=21 (1 PI + 20 LinkFinder API)
- Relationships=622: JS_TO_ENDPOINT=400, HISTORICAL_URL=153, **JS_API_AND_LIVE=20**, **HISTORICAL∩JS=6**, SECRET→JS=14
- SI: raw≈113 → candidates=14 (LEAD=12, LIKELY_BENIGN=2), suppressed=99
- Historical validations: REDIRECTED=40, NOT_RUN=63
- Smart fuzz: INTERESTING=2, DUPLICATE=5
- Hunter **as written during run**: 28 entries (ssrf HIGH_SIGNAL=1, linkfinder=25, smartfuzz=2) — **RESEARCH_CONTEXT=0**

### #137 superdrug.com
- Health: **DEGRADED** (Nuclei PARTIAL)
- URLs=96262, LinkFinder raw high, SI raw=272 → candidates=174 (LEAD=93, HIGH_SIGNAL=81), suppressed=17
- Relationships: SECRET→JS=174; **no HISTORICAL∩JS / JS∩live** in export summary types of interest
- Historical: REDIRECTED=36, BLOCKED=4, NOT_RUN=353
- Hunter during run: 9 (linkfinder=2, smartfuzz=7) — **RESEARCH_CONTEXT=0**

### Root cause (RESEARCH_CONTEXT missing on both live runs)
`write_pipeline_exports.py` (creates HISTORICAL_PATH_AND_JS_API / JS_API_AND_LIVE_ENDPOINT) runs in **Pipeline Health Report** *after* the last `hunter_queue_builder` call (post representation differential).

### Fix
Rebuild Hunter **after** write_pipeline_exports + export_sra_handoff.

### Offline proof after fix (rebuild on harvested artifacts)
- #136 gains RESEARCH_CONTEXT from existing relationship edges
- SI→Hunter still OFF

---

## CYCLE — 2026-10-08 — finishing pass (ranking + handoff + live run)

### Commits
- `0de17fc` — Hunter RESEARCH_CONTEXT prefer historical, dedupe, cap 40
- `6baf7ba` — sra_handoff relationship type counts + SI artifact paths

### Live run
Dispatched Zero Track light / capital.com / authorized_open_scan=true
Run: **37723656028** on SHA `0de17fc` (in progress during session)

### Status
NOT PROJECT_COMPLETE — awaiting full live harvest of #37723656028
SI→Hunter still OFF · SI-5 still NOT READY

---

## CYCLE — 2026-10-08 — Hunter RESEARCH_CONTEXT ranking + dedupe

### Change
- Prefer HISTORICAL_PATH_AND_JS_API before JS_API_AND_LIVE_ENDPOINT
- Cap 40 (was 20)
- Exclude targets already present in higher-priority queue entries

### Status
**TESTED** · SI→Hunter still OFF · not findings

---

## CYCLE — 2026-10-08 — LinkFinder API→endpoint model + JS∩live relationships

### #134 real-artifact chain
Hunter RESEARCH_CONTEXT for HISTORICAL∩JS: **6 verified** (full export→hunter).

### Next slice (post reassessment)
1. Merge LinkFinder `API_ROUTE` into `meta/endpoints.jsonl` (dedupe)
2. Relationship `JS_API_AND_LIVE_ENDPOINT`
3. Hunter RESEARCH_CONTEXT includes both relationship types (limit 20)

### Measured (#134)
| Metric | Before | After |
|---|---:|---:|
| endpoints modeled | 9 | **29** |
| JS_API_AND_LIVE_ENDPOINT | 0 | **20** |
| HISTORICAL_PATH_AND_JS_API | 6 | 6 |
| Hunter RESEARCH_CONTEXT | 6 | **20** (cap) |
| relationships total | ~610 | **~650** |

SI→Hunter still OFF. Not findings.

---

## CYCLE — 2026-10-08 — Hunter RESEARCH_CONTEXT for HISTORICAL∩JS edges

### Selection
After whole-project reassessment: highest READY = present cross-engine relationships in Hunter as **research context**, not findings.

### Change
`pipeline/detection/hunter_queue_builder.py`
- `load_cross_engine_relationships()`
- priority `RESEARCH_CONTEXT` (lowest)
- **only** `HISTORICAL_PATH_AND_JS_API` (SI secret edges excluded)

### Measure (#134)
RESEARCH_CONTEXT entries from relationships when present.

### Status
**TESTED + REPLAY-capable** · SI→Hunter still off · not a vulnerability claim

---

## CYCLE — 2026-10-08 — Cross-engine relationships (historical∩JS, secret→file)

### Selection (non-SI)
Whole-project reassessment: SI bookkeeping closed; highest READY = **relationship correlation**.

### Change
`write_pipeline_exports.py`:
- `HISTORICAL_PATH_AND_JS_API` — path in wayback/gau/historical_pivots ∩ LinkFinder WEB/API routes
- `SECRET_CANDIDATE_TO_JS_FILE` — SI candidate fingerprint → JS file (not Hunter)

### #134 replay
```
HISTORICAL_PATH_AND_JS_API = 6
SECRET_CANDIDATE_TO_JS_FILE = 14
relationships total ≈ 610
```

### Status
**REAL-ARTIFACT VERIFIED** · no Hunter promotion · no SRA import

---

## CYCLE — 2026-10-08 — SI bookkeeping 115=14+101 + export index

### Bookkeeping
Resolved 115 ≠ 100+14: one Mantra `[+]` empty-token line was filtered without quarantine.
Fix: quarantine `empty_token`. Replay: **14 + 101 = 115**.

### Export
`recon_export.v1` / target_profile counts now index:
- meta/secret_candidates.json
- meta/secret_candidates_si4.json  
- meta/secret_suppressed.jsonl

No Hunter promotion. Raw js_deep remains authoritative.

### Global reassessment
SI tunnel stopped for further filters. Export indexing is the highest-value READY non-filter improvement for signal handoff.

---

## CYCLE — 2026-10-08 — Signal-loss audit + SI-2 quarantine journal

### Question
Where did 101/#134 "dropped" go? Was signal destroyed?

### Answer
1. **Raw detector files intact** (`js_deep/secretfinder_secrets.txt` etc. still authoritative; SI-2 never deletes them).
2. Suppression was **in-memory only** → recoverable by re-run / re-parse.
3. Added **quarantine**: `meta/secret_suppressed.jsonl` — fingerprint + drop_reason, **no raw secrets**.

### #134 drop_reason breakdown (100 suppressed + 14 candidates ≈ 115)
```
uuid_possible_creds_or_heroku: 35
possible_creds_js_code_fragment: 32
short_authorization_api: 25
twilio_sid_shape_mismatch: 7
modal_keys: 1
```

### Policy
```
contextualize > quarantine > suppress
```
Hard-delete of raw evidence is **not** used.

### Status
**SIGNAL-LOSS AUDIT COMPLETE** · quarantine **IMPLEMENTED + REPLAYED**
Hunter still **NOT CONNECTED** · SI-5 still **NOT READY**

---

## CYCLE — 2026-10-08 — Twilio SID shape filter (SI-2)

### Evidence
#134 Twilio-shaped hits were 34-char strings with prefixes `ace-`/`Acti`/`actS` — **not** `AC` + 32 hex (real Twilio Account SID).

### Fix
`TWILIO_SID_RE = ^AC[0-9a-fA-F]{32}$` — drop non-matching `twilio*` SecretFinder rules only.

### #134 cumulative SI-2 (raw 115)
| Stage | observations |
|---|---:|
| after prior filters + possible_Creds JS | 21 |
| after Twilio shape | **14** |
| dropped cumulative | **101** |

SI-4 on 14: LEAD=12, LIKELY_BENIGN=2 (recaptcha), code_fragment=0, provider_shaped=0

### Tests
`TwilioSidShapeFilter` + suite **14 passed**

### Global sweep
- SI-5 / Hunter: **NOT READY**
- SQLi/SSTI: present in workflow but not selected (no new proven correctness gap this cycle)
- Remaining LEADs: short credential_shaped + Mantra — low promotion priority

### Status
**LIVE-ARTIFACT VERIFIED** · Hunter **NOT CONNECTED**

---

## CYCLE — 2026-10-08 — SI-2 possible_Creds JS-fragment suppression

### Symptom
SI-4 showed 28/52 `code_fragment` = long SecretFinder `possible_Creds` matching minified JS (pass*/;let/var).

### Root cause
SI-2 passed JS snippets as observations; SI-4 only re-labeled them.

### Fix
`_is_js_code_fragment()` applied **only** to `possible_Creds`:
- len≥80 with `;`/`{}` OR
- JS keywords let/var/const/function/`=>` OR
- ≥2 semicolons
Short/medium non-JS possible_Creds preserved.

### #134 before → after
| Metric | Before | After |
|---|---:|---:|
| observations | 52 | **21** |
| code_fragment (SI-4) | 28 | **0** |
| LEAD (SI-4) | 22 | **19** |
| LIKELY_BENIGN | 30 | **2** (recaptcha) |
| credential_shaped | 10 | **7** |
| multi-detector dropped | 0 | 0 |

### Tests
`PossibleCredsJSFragmentFilter` + full SI suite — 10+ passed

### Status
**LIVE-ARTIFACT VERIFIED** (#134 replay)
Hunter still **NOT CONNECTED**

### Global sweep next READY
Remaining LEADs are Twilio-shaped / short credential_shaped / Mantra — SI-5 currentness not READY without auth validation.
Higher product value may be: stop inventing SI phases; protect contracts; optional Twilio public-SID heuristic at SI-2.
No mandatory engine switch proven without dependency audit beyond SI noise.

---

## CYCLE — 2026-10-08 — SI-4 Context/Classification on #134 LEADs

### Evidence source
Real artifact #134 capital `js_deep` → SI-2 (52 LEAD) → SI-4

### Measured after SI-4
```
n=52
LEAD=22
LIKELY_BENIGN=30
HIGH_SIGNAL=0
CONFIRMED=0

by_candidate_type:
  code_fragment=28          # possible_Creds long JS snippets
  provider_shaped_identifier=7  # Twilio-shaped (often public SID class)
  credential_shaped=10
  token_like=5              # Mantra
  public_client_identifier=2 # google reCAPTCHA site key
```

### Implementation
- `scripts/si4_classify.py` — explainable context signals + benign indicators
- Never CONFIRMED; no currentness/capability claims
- Workflow writes `meta/secret_candidates_si4.json` after SI-2
- Tests: `tests/test_si4_classify.py`

### Usefulness
Analyst-facing: 52 undifferentiated LEADs → **22 LEAD + 30 LIKELY_BENIGN** with reasons.
Still **not Hunter-connected**.

### Status
**OFFLINE VERIFIED on LIVE ARTIFACT** (#134 replay)

### Next READY (sweep)
Optional: SI-5 currentness only with authorized validation contract
Or improve possible_Creds suppression at SI-2 parse (long fragments) — higher filter value
Hunter remains blocked until promotion criteria exist

---

## CYCLE — 2026-10-08 — LIVE-ARTIFACT REPLAY (#134 capital js_deep)

### Artifact
GitHub Actions results **11509197923** / run **37660905816** (#134) capital.com

### Replay
`scripts/si2_from_js_deep.py` on real `js_deep/*`

| Metric | Value |
|---|---:|
| raw_total (SF+GL+TH+Mantra) | **115** |
| post-filter observations | **52** |
| canonical candidates | **52** |
| hard_negative_or_noise_dropped | **63** (~55%) |
| HIGH_SIGNAL | **0** (no multi-detector corroboration on this artifact) |
| LEAD | **52** |
| CONFIRMED | **0** |
| multi-detector merges | **0** |

### Quality notes
- Gitleaks sole hit was MODAL_KEYS class → filtered (correct)
- Heroku UUID / possible_Creds UUID → filtered
- Short authorization_api (<24 chars) treated as noise
- Twilio-shaped SIDs remain LEAD (single detector; may be public client IDs)
- **No raw secrets** in `secret_candidates.json` (no AKIA/ghp/xox contiguous)

### Usefulness vs raw
Analyst-facing surface: 115 noisy lines → 52 LEAD fingerprints with provenance.  
Not yet Hunter-ready (no HIGH_SIGNAL, no context/currentness).

### Change this cycle
Tighten short `authorization_api` filter + emit `raw_line_counts` / `hard_negative_or_noise_dropped` in report.

### Status
**LIVE-ARTIFACT REPLAY VERIFIED** (offline processing of real run artifact)

### Next READY
**SI-4 context** on real LEAD classes (e.g. twilio_account_sid vs public client id heuristics) — still **no Hunter**

---

## CYCLE — 2026-10-08 — js_deep → SI-2 real-data adapter

### Problem
SI-2 was offline-only; live `js_deep/*` shapes were not consumed.

### Implementation
- `scripts/si2_from_js_deep.py` — parse SecretFinder / Gitleaks / TruffleHog / Mantra
- Hard-negative filters: MODAL_KEYS, Heroku UUID, possible_Creds UUID, placeholders
- Content fingerprint merges multi-detector hits
- Output: `meta/secret_candidates.json` — **no raw secrets**, **not Hunter**
- Fixtures: `tests/fixtures/js_deep_results/`
- Tests: `tests/test_si2_from_js_deep.py` (3 passed)
- Workflow: runs after Mantra in Zero Track

### Measured (live-shaped fixture)
```
obs=5 → canonical=3
HIGH_SIGNAL=1 (AWS ×3 detectors)
LEAD=2
raw AKIA never in output
```

### Status
**OFFLINE VERIFIED** (live-shaped)
NOT LIVE VERIFIED on capital artifact this cycle
NOT SI-7 Hunter integration

### Next READY
Optional: offline replay on harvested js_deep from a past run when artifacts available
SI-4 context only after measured live-shaped value

---

## CYCLE — 2026-10-08 — SI-2 Canonical secret candidates (dedupe + provenance)

### Implementation
- `scripts/si2_canonicalize.py` — merge multi-detector observations into one candidate
- classification LEAD → HIGH_SIGNAL on corroboration; **never CONFIRMED** from pattern alone
- `tests/test_si2_canonicalize.py`

### Status
**SI-2 OFFLINE VERIFIED** (unit)
NOT wired to live Hunter Queue (would flood; requires SI classification gates)

### Next READY
Optional: map live `js_deep/*` detector outputs → SI-2 offline on harvested artifact
Do not auto-promote to Hunter without FP gates from SI-1 classes

---

## CYCLE — 2026-10-08 — SI-1 Deterministic Secret Intelligence Benchmark

### Decision
Protected contracts remain CLOSED. Highest-value READY work: SI-1 offline oracle benchmark.

### Design constraint
Fixtures never store contiguous provider-shaped secrets (GitHub push protection).
Oracle `inject.parts` joined only in memory during `si1_benchmark.py`.

### Measured
```
tp=6 fp=0 tn=7 fn=0 precision=1.0 recall=1.0
```

### Status
**SI-1 OFFLINE VERIFIED**

### Next READY
SI-2 canonical multi-detector candidate + provenance (no Hunter flood)

---

## FINAL GATE — 2026-10-08 — V1→V4 finish audit (cross-repo)

### Gate status (evidence-based)

| Gate | Status | Evidence |
|---|---|---|
| **V1 reliability / truthfulness** | **SATISFIED** | ERROR≠EMPTY, OOB_NOT_SEEN≠CONFIRMED, PARTIAL≠CLEAN; #134/#135 live |
| **V2 export / Hunter / observations** | **SATISFIED** | recon_export.v1, Hunter 27 after scheme-only filter LIVE #135 |
| **V3 intelligence loops** | **SATISFIED** | Historical, Representation, Smart Fuzz honesty, LinkFinder API — live closed earlier |
| **V4 integration / handoff / freeze** | **SATISFIED (offline E2E)** | BBCI `sra_handoff.json` → SRA `372ff70` ClosedLoop offline episode |

### Cross-repo path
```
BBCI producer (meta/sra_handoff.json)
  → SRA normalize_bbci_artifact (sra_handoff.v1)
  → ReconResultAdapter
  → OpportunityEngine
  → ClosedLoopRunner (offline lab scenario)
```
SRA HEAD: `372ff70`  
Tests: `test_sra_handoff_adapt.py` + offline E2E suite green offline.

### Explicitly NOT claimed
- Live SRA research episode against capital.com HTTP
- SI-1…SI-9 mature secret intelligence product (SI-0 audit only; not required for V1 product finish)
- Sengi runner restoration (environment)
- Nuclei error_rate ≈0 (remains DEGRADED/PARTIAL — truthful)

### Protected contracts
Unchanged and verified by latest live #135 + offline SRA path.

### PROJECT_COMPLETE criteria
Approved BBCI V1 product finish line (recon→evidence→Hunter→export→adapter handoff) is met with offline cross-repo E2E proof. Remaining items are optional expansion or environment, not open REQUIRED product dependencies.

**Declaration:** PROJECT_COMPLETE for approved BugBountyCI V1 finish line + offline adapter handoff.

---

## CYCLE — 2026-10-08 — Cross-repo BBCI → SRA handoff OFFLINE VERIFIED

### Problem
BBCI-side `meta/sra_handoff.json` alone does not prove SRA consumption.

### SRA work (security-research-agent)
- HEAD: `6880654`
- `bbci_contract.normalize_bbci_artifact` recognizes `bugbountyci.sra_handoff.v1`
- Endpoint **host** preserved on normalize
- Fixture: `examples/fixtures/bbci/capital_sra_handoff.json` (from #135 capital)
- Tests: `tests/test_sra_handoff_adapt.py` (2 passed)
- `run_offline_sra_handoff_adapt()` — adapt stage, no live HTTP

### Evidence
```
primary_host=capital.com
n_endpoints>=5
contract_ok=True
stages.adaptation=True
```

### Status
**OFFLINE VERIFIED** (cross-repo contract + ReconResultAdapter)
NOT live research episode (ClosedLoop) against capital — would be SRA runtime, not required to prove producer→adapter path.
NOT PROJECT_COMPLETE (full finish line still includes broader product gates).

### BBCI side
Handoff projector remains CLOSED (deterministic). No multi-hour re-run required for this contract proof.

### Next READY (auto-select by finish-line impact)
Evaluate remaining: SI track vs full offline ClosedLoop on handoff vs documentation freeze — only if still required by Master Architecture finish line.

---

## CYCLE — 2026-10-08 — SRA handoff projection (finish-line dependency)

### Context after #135
Scheme-only Hunter filter LIVE VERIFIED. No multi-hour reconfirm.
Highest finish-line gap: BBCI `recon_export.v1` is producer-shaped; SRA
`ReconResultAdapter` expects consumer fixture shape (`primary_host`, `endpoints[]`).

### Implementation (BBCI only — boundary preserved)
- `scripts/export_sra_handoff.py` → `meta/sra_handoff.json` (`bugbountyci.sra_handoff.v1`)
- Workflow emits handoff after pipeline exports
- `recon_export` artifact index declares `sra_handoff`
- Tests: `tests/test_sra_handoff.py`

### Offline evidence (#135 capital results)
- primary_host=capital.com
- endpoints=27 (endpoints.jsonl + linkfinder API_ROUTE)
- minimal contract_ok=True

### Status
IMPLEMENTED + TESTED + ARTIFACT REPLAY
NOT full E2E with security-research-agent process (that remains SRA-side offline_bbci_episode).
This closes the **BBCI-side handoff artifact** gap only.

### Next READY
1. Optional: SRA-side offline episode against `meta/sra_handoff.json` (other repo)
2. SI-1 only if chosen over handoff/E2E
3. Do not re-run long Zero Track solely for this deterministic projector

---

## CYCLE — 2026-10-08 — scheme-only Hunter filter LIVE VERIFIED (#135)

### Run
- **ID:** 37693581179
- **SHA:** `b3564ec` (includes `9b3aa3a` filter)
- **Target:** capital.com · light · **success** · ~171 min

### Expected vs actual
| Check | Expected | Actual |
|---|---|---|
| scheme-only REDIRECTED in `historical_validations.jsonl` | present (evidence retained) | **40 REDIRECTED**, all scheme-only |
| `historical_pivot` in Hunter | **0** for scheme-only | **0** |
| Useful engines retained | SSRF / API / smart-fuzz if surface allows | **27** = 1 ssrf HIGH_SIGNAL + 25 linkfinder_api + 1 smart-fuzz |
| OOB honesty | NOT_SEEN if oob empty | OOB_NOT_SEEN ×1 · oob_findings empty |
| Export index | nuclei_track + linkfinder + smart metrics | present |

### Status
**FIXED+LIVE VERIFIED** — scheme-only historical redirects excluded from Hunter; evidence kept in validations artifact.

### Protected contracts
No regression observed on OOB / API→Hunter / export / DEGRADED health (Arjun ERROR + Nuclei PARTIAL truthful).

### Next READY (dependency sweep)
Not PROJECT_COMPLETE. Highest remaining finish-line directions (pick by evidence, no feature invent):
1. Human consumption of remaining Hunter (auth/trading API + SSRF differential)
2. SI-1 only if Secret Intelligence chosen as next track
3. ReconResultAdapter handoff verification (outside pure BBCI scanner work)
4. Environment: Sengi quota when available

---

## CYCLE — 2026-10-08 — LIVE VERIFY scheme-only Hunter filter (IN PROGRESS)

### Reconcile
- HEAD at dispatch: `b3564ec`
- Code contains `_is_scheme_only_redirect` + ENGINE_TIER (`9b3aa3a`)
- #134 was last success on `5b8941d` (pre-filter code for hunter builder)

### Action
Dispatched light authorized Zero Track on **capital.com**:
- **Run:** https://github.com/Tawffik/BugBountyCI/actions/runs/37693581179
- **Purpose:** LIVE prove Hunter omits scheme-only historical REDIRECTED; retains SSRF/API/smart-fuzz signals
- **Expected:** historical_pivot count in hunter_queue ≈ 0 for scheme-only; linkfinder_api + ssrf present if surface allows

### Status
LIVE VERIFICATION **IN PROGRESS** — not yet VERIFIED

### Independent offline
Unit tests for scheme-only + OOB/API hunter contracts executed in agent environment during wait.

### Next after harvest
Compare expected vs actual → close LIVE VERIFICATION PENDING or fix → dependency sweep (not auto SI-1)

---

## CYCLE — 2026-10-08 — Track A Review of 28 Hunter candidates (NO additional code fix)

### Artifact
Replay of `hunter_queue_builder` @ `9b3aa3a` on #134 results (`37660905816` / capital.com).
Queue path: `detection/hunter_queue.md` → **28 entries**.

### Classification summary
| Class | Count | Notes |
|---|---:|---|
| A Actionable research surface | ~14 | auth/trading/user/ums API paths |
| B Useful + needs manual validation | ~6 | SSRF×2 (differential only), api-website roots/sync, some auth |
| C Low value | ~6 | bare `/api`, country.*, sentiment, cmp/test-cmp, smart-fuzz IP:8443 |
| D Derivative | 1 pair | SSRF http vs https same `page` param — treat as one research thread |
| E Noise / should not be in Hunter | 0 | after scheme-only filter |

**HIGH_SIGNAL ≠ CONFIRMED.** Both SSRF show OOB probe language / OOB_NOT_SEEN; `oob_findings.txt` empty.

### Provenance
- Run id in header when `GITHUB_RUN_ID` set (replay: 37660905816)
- linkfinder_api: source JS hash present; **20/25 targets are host-relative** — human must bind host
- historical scheme-only: excluded from queue; retained in `historical_validations.jsonl`
- smart-fuzz: short evidence line (status delta only)

### Decision
**NO FIX** — no further code change from this review.
Remaining limitations are researcher-consumable, not queue-breaking noise.

**LIVE VERIFICATION PENDING** for `9b3aa3a` scheme-only exclusion (deterministic offline only so far).

**SI-1 not started.**

### Next READY (single)
Optional: one light authorized live run to confirm Hunter omits scheme-only historical and retains SSRF/API — **or** human research on the ~14–20 actionable API/auth candidates. Not automatic SI-1.

# ENGINEERING LEDGER — BugBountyCI / Zero Track

> **Read this file first, before touching any code.** This is not a
> changelog. It is the project's memory, because chat sessions don't
> persist and this repo is the only thing that does. Every fix,
> without exception, gets logged here with its evidence — not just
> "what changed" but "why this was broken, how we know it's fixed, and
> what it depends on." If you fix something and don't update this
> file, the next session will re-discover the same bug from scratch,
> or worse, "fix" something that was already fixed and break it again.

---

## CYCLE — 2026-10-08 — Track A Hunter usefulness (scheme-only historical)

### Decision (reconcile first)
- **Not** auto SI-1 (secret track not higher-value than Hunter product surface)
- **Not** reopen OOB/API/Representation/SmartFuzz
- **Track A:** #134 Hunter had 40/68 entries = scheme-only http→https REDIRECTED (same host/path)

### Problem
Hunter product surface diluted: research priority list dominated by low-value scheme upgrades.

### Evidence
`info_disclosure/historical_validations.jsonl` on #134: 40 REDIRECTED, all scheme_only.

### Fix
`9b3aa3a` `hunter_queue_builder.py`:
- skip scheme-only REDIRECTED in queue (artifact retained)
- ENGINE_TIER: ssrf/API above historical
- header: Run id + engine counts

### Offline replay (#134 artifacts)
Before: 68 entries (40 historical)
After: **28** (2 ssrf HIGH_SIGNAL + 25 linkfinder_api + 1 smart-fuzz)

### Tests
`tests/test_hunter_scheme_only_redirect.py`

### Status
IMPLEMENTED + TESTED + ARTIFACT REPLAY VERIFIED
LIVE VERIFICATION PENDING (optional light run — behavior deterministic from validations.jsonl)

### Next READY
- Optional live light to pack new hunter semantics in CI artifact
- SI-1 only if secret track chosen deliberately
- Human review of remaining 28 capital candidates

---

## CYCLE — 2026-10-08 — #134 live + SI-0 Secret Intelligence Audit

### HEAD
`5b8941d` (OOB honesty + LinkFinder API Hunter seeds; #134 ran on this SHA)

### LIVE — capital.com #134 / `37660905816` / success ~173m
| Contract | Actual |
|---|---|
| OOB honesty | `OOB_NOT_SEEN`×2; probe FIRED; zero "callback registered"; `oob_findings.txt` empty |
| linkfinder_api → Hunter | **25** INTERESTING |
| Hunter total | **68** (40 historical + 25 API + 2 ssrf + 1 smart-fuzz) |
| LinkFinder | API~30 · WEB~897 · STATIC~1789 |
| Smart Fuzz | DIFFS_GENERATED · findings=1 · post_ac=4 |
| nuclei_track | PARTIAL ~45.8% errors — not CLEAN |
| recon_export index | nuclei_track + linkfinder_summary + smart_fuzzing_metrics present |

**Status:** OOB + API-Hunter gaps **CLOSED / LIVE VERIFIED**. Do not reopen without regression.

### SI-0 — Secret detector audit (repo + #134 artifacts) — COMPLETE

**Do not build a new secret scanner.** Behavior is known from evidence:

| Detector | Artifact | #134 capital.com | Hunter? | Notes |
|---|---|---:|---|---|
| SecretFinder | `js_deep/secretfinder_secrets.txt` | 108 lines | No | Heavy FP pattern classes: possible_Creds 39, Heroku API KEY 35 (UUID-shaped), authorization_api 25, twilio_account_sid 7 |
| Gitleaks | `js_deep/gitleaks_findings.json` | 1 | No | `generic-api-key` on JS `MODAL_KEYS` identifier — **false positive** |
| TruffleHog | `js_deep/trufflehog_findings.jsonl` | 0 | No | Empty this run |
| Mantra | `js_deep/mantra_findings.txt` | 8 | No | Mix of empty tokens / public-looking captcha / noise |
| Cariddi | `js_deep/cariddi_findings.txt` | 100 | No | Mostly **URL discovery** (robots/sitemap), not secret intelligence |

**Root gaps (evidence-backed, not implemented this cycle):**
1. No canonical secret candidate schema / dedupe across detectors
2. No FP resistance for UUID/Heroku/generic-api-key on JS identifiers
3. No Hunter promotion path (correct for now — would flood queue)
4. No phase/health file for secret sub-pipeline (counts only in funnel text)
5. Cariddi output is not "secrets" — naming/consumer mismatch

**SI-0 exit condition met:** exact current behavior known from repository + #134 artifacts.

**Next READY (only if continuing secret track):** SI-1 deterministic sanitized fixtures + baseline metrics (TP/FP/dup/provenance) — *not* a new detector.

### Protected contracts (still hold)
ERROR≠EMPTY · PARTIAL≠CLEAN · OOB_NOT_SEEN≠OOB_CONFIRMED · HIGH_SIGNAL≠CONFIRMED · INTERESTING≠VULNERABILITY · LinkFinder raw≠API · Historical/Representation closed unless regression

### Environment
Sengi quota exhausted historically → ubuntu-latest interim; not an architecture rewrite.

### Anti-loop decision
Reliability/intelligence honesty slices for OOB+API are verified. Secret path is audited (SI-0). Further secret work must start at SI-1 benchmark, not SI-7 queue flood.

---

## 0. The one thing to hold onto

**This is not a tool collection. It is one pipeline whose only job is:
turn a domain name into a short list of things a human should actually
look at, with as little noise as possible, on ANY target — without a
person having to configure it per-target.**

Every phase below exists to serve that sentence. If a phase doesn't
make the final list shorter, more accurate, or more target-specific,
it isn't done yet, however clean its own code is. "It has tests" and
"it produces a good result for a bug bounty" are different claims —
this project has repeatedly (see §2) shipped the first and mistaken it
for the second.

**Governing document:** the Notion page "BugBountyCI — Master
Architecture, Audit & Evolution Roadmap"
(https://app.notion.com/p/3e0dac31e880817d93d3cd5e4b92a62f). Its source
of truth hierarchy (§65): actual repo code > current run artifacts >
that Notion page > this file / docs/V2_ROADMAP.md / docs/
PROJECT_FULL_STATE.txt > general ideas. Read the Notion page's §61
execution order before starting new work — it puts "add a new engine"
LAST (step 9), after reliability/canonical-observations/target-model/
candidate-intelligence are solid, and this project has repeatedly
jumped ahead of that order (see §3).

---

## 1. Architecture map — what feeds what, and why each link exists

```
Recon (subdomains, live hosts, URLs, JS, params)
        │
        ├─→ target_profile.json ──────────┐
        ├─→ vocabulary.json (word-level)  │  Smart Fuzzing V1
        ├─→ predicted_paths.json ─────────┤  (target_profile.py → wolf_selector.py
        │   (pattern_predictor.py:        │   → wordlist_builder.py → ffuf →
        │    this target's OWN grammar,   │   response_diff.py → interesting.txt)
        │    not a static wordlist)       │
        └─→ parameter_intelligence.json ──┼──→ Detection Engines
            (real endpoint→param map)     │    (access_control_engine.py,
                                          │     open_redirect_engine.py,
                                          │     ssrf_engine.py — all on the
                                          │     same Detection Engine Framework,
                                          │     engine.py: candidates → detect
                                          │     → adapter (OOB) → verify (replay))
                                          │
                                          ▼
                              detection/engine_results.json
                                          │
                    ┌─────────────────────┼─────────────────────┐
                    ▼                     ▼                     ▼
        hunter_queue_builder.py   metrics_builder.py      OOB Check (Interactsh)
        → hunter_queue.md         → metrics.json          → oob_findings.txt
        (ONE ranked file,         (Signal Precision —      (real callback
         the actual deliverable)  the only number that      confirmation for
                                  should be trusted to       any engine that
                                  say "did this get          registered a
                                  better or worse")          label)
```

**Why parameter_intelligence.json exists and matters:** it's the
single real endpoint→parameter map for THIS target. SSRF Engine reads
it instead of re-deriving its own weaker view of urls/all.txt — this
is the difference between "guess a URL might take ?url=" and "this
target's own recon already proved it does." Any future engine that
needs parameters (a real IDOR engine, an LFI engine) should read this
file too, not build a fourth parser.

**Why pattern_predictor.py's output feeds wordlist_builder.py and
nothing else yet:** it was built to be engine-agnostic (emits
`predicted_paths.json`, not tied to fuzzing), but access-control and
open-redirect still use their OLD static candidate sources
(PATH_MUTATIONS, a fixed param-name list) — see §4 item 2, this is the
single most requested-and-not-yet-done piece of "stop treating engines
like separate tools."

**Why the status/health layer (`meta/phases/*.json`) sits underneath
everything:** every phase, in bash (`pipeline_lib.sh`) or Python
(`engine.py`'s `write_phase_status`), writes the SAME status vocabulary
(`ok|empty|error|skipped_starved|skipped`) so one future health report
can read every phase the same way, regardless of which language wrote
it or which run it was. Before this (through 2026-09-26), a script
exiting 0 meant nothing — see bug #16 below.

---

## 2. Bug ledger — every real bug found, with evidence, chronological

Rule for this table: a row only gets added when there was a **specific
piece of evidence** (a number, a log line, an empty file that should
have had content) — not "this seems better now." "Status" is honest:
`FIXED+VERIFIED` means a live GitHub Actions run confirmed it after the
fix; `FIXED (unverified)` means the fix shipped but no live run has
confirmed it yet — check that before assuming it's actually closed.

| # | Component | Symptom (the evidence) | Root cause | Fix commit | Status |
|---|---|---|---|---|---|
| 1 | `zero-track-hunter.yml` | `Invalid workflow file`: one `run:` block's `${{ }}` expression exceeded GitHub's 21,000-char limit | Bash+Python heredoc with repeated `${{ env.X }}` inline instead of real env vars | `7c22115` | FIXED+VERIFIED |
| 2 | naabu/subfinder/assetfinder | Steps could hang indefinitely (no timeout) | Missing `timeout` wrapper on long-running recon tools | `56d3c87`, `5d10ace` | FIXED+VERIFIED |
| 3 | `response_diff.py` | 21/21 ffuf hits classified INTERESTING — statistically impossible if classification worked | `or True` in the baseline-matching condition — every host compared against every baseline | `cfa2d2b` | FIXED+VERIFIED (21→3 real INTERESTING + 18 DUPLICATE on the same real superdrug.com data) |
| 4 | `vocabulary.py` | 58,932 words / 4MB, 99.7% single-source | No filter for hex/hash-looking asset filenames (cache-busting build hashes) | `5248926` | FIXED+VERIFIED (→ 2,000 words / 140KB) |
| 5 | `baseline.py` | 34 hosts in live.txt, only ~16-20 in baseline.json, no warning | Hardcoded `--max-hosts=20` silently truncating, no logging | `9d8ea36` | FIXED+VERIFIED |
| 6 | `live_host_probing.sh` + `target_profile.py` | `tech.json` = 0 bytes on every run, every target | `httpx` call missing `-td` (tech-detect) flag entirely, AND separately the JSON parser expected single-object JSON but httpx writes NDJSON | `9d8ea36` | FIXED (this specific cause), but see #6 below — the file was STILL empty afterward for a different reason |
| 6b | same | `tech.json` still 0 bytes after fixing #6 | Cloudflare rejects httpx's Go TLS fingerprint on some targets — confirmed via `curl` succeeding on the exact same URL where `httpx` returned 0 bytes on both Tor AND direct | `57d6617` (real curl fallback added) | FIXED+VERIFIED (curl-based tech detector, `Cloudflare` correctly detected on a target httpx fully failed on) |
| 7 | Open Redirect / Access-Control (design, not yet a bug) | — | Tor-only by default, no fallback | `b40812f`, `fd8b449` | FIXED+VERIFIED (DIRECT-first is now the rule everywhere network calls happen) |
| 8 | `access_control_engine.py` | 4/4 access-control candidates HIGH_SIGNAL on a real run | Cloudflare edge errors (520-527, e.g. 525 SSL handshake failed) classified as a legitimate differential signal | `28984d7` | FIXED+VERIFIED (4→0 HIGH_SIGNAL false, 2 genuine LEAD) |
| 9 | `engine.py` | Access-Control's findings disappeared once Open Redirect ran | `engine_results.json` written with `mode="w"` (overwrite) instead of merge, called separately by each engine's own CLI script | `b03caf0` | FIXED+VERIFIED |
| 10 | IDOR (whole engine) | Built a new IDOR engine from scratch | Didn't check first — a better, already-working IDOR step (`AI Agent Phase 5`) already existed in the workflow | `477c9bb` | FIXED (deleted the duplicate, upgraded the existing one instead) — **the single most expensive process lesson in this ledger; see §5** |
| 11 | `live_host_probing.sh` | `[FTL] verbose flag is incompatible with silent flag` — every single httpx call failing with exit=1 | A `-v` flag added for diagnosis (session before) was never removed, and directly conflicts with the pre-existing `-silent` flag | `02457b5` | FIXED+VERIFIED (confirmed zero FTL errors on a live okx.com run) |
| 12 | `zero-track-hunter.yml` (dalfox/arjun auth) | Dalfox XSS findings = 0 on **every single run reviewed** (#96-#99), regardless of target | `AUTH_ARGS` built once with Arjun's flag syntax (`--headers`, real) and reused for Dalfox, which only accepts `-H` — confirmed via `logs/dalfox.log`: `Error: unknown flag: --headers` on every run where `AUTH_COOKIE` was set | `fc384db` | FIXED (unverified — needs a run with AUTH_COOKIE set to confirm Dalfox actually finds anything now that it can start) |
| 13 | `pattern_predictor.py` | 300 predictions, 1 of 9 unique action words was `ohuxaq` — an analytics-beacon URL segment, not a real word | `_looks_like_word` only rejected ALL-CAPS random tokens (`isupper()`) | `9d8ea36`-era fix inside `42803f0`'s own dev cycle (see #14 for the harder follow-up) | FIXED, but incomplete — see #14 |
| 14 | `pattern_predictor.py` | On a LATER real run, `igibxoc` (mixed-case, e.g. from `.../IgIbxOc/...`) polluted ~300 predictions — every single resource on the site got a fake `/{id}/igibxoc` candidate | The #13 fix only checked `.isupper()` — a mixed-case random token isn't all-uppercase, so it passed straight through | `fc384db` | FIXED+VERIFIED (re-ran the predictor against the exact real run's full URL list: `igibxoc` gone, all 9 remaining action words real) |
| 15 | `ssrf_engine.py` | 2 candidates classified HIGH_SIGNAL on the first live production run | Detection matched on a single generic substring (`"metadata"` or `"169.254.169.254"`) in the response body — real proof it was false: `ai_agent/oob_findings.txt` came back EMPTY, meaning neither server ever actually attempted the fetch | `0a67732` | FIXED+VERIFIED (same run's candidates: 60/60 correctly NOISE after the fix) |
| 16 | `smart_fuzzing.sh` + all 3 `run_*.py` detection scripts | A script could crash outright and still report success — no way to distinguish "ran, found nothing" from "actually failed" | Unconditional `exit 0` (bash) / no structured status output (Python) | `6961ac6` | FIXED+VERIFIED (`meta/phases/{smart_fuzzing,access_control,open_redirect,ssrf}.json` all present and accurate on a live run) |
| 17 | `wordlist_builder.py` | On a real run's actual `target_wordlist.txt`: Wolf = 220/300 lines (73%), `vocabulary.json` (this target's own evidence) = 5/2000 available words (0.25%) | Wolf's ~4000-entry output added to the candidate set uncapped, AND the ranking function put "not in Wolf" ahead of vocabulary words — generic beat target-specific, backwards | `970dac2` | FIXED (unverified — needs a live run to confirm the real proportions; local re-run against the exact data that exposed the bug showed Wolf 220→100, vocabulary 5→119) |
| 18 | Workflow step ordering | SSRF Engine's findings wouldn't appear in that same run's own `hunter_queue.md`/`metrics.json` | New step was inserted right before "OOB Check" — but AFTER "Hunter Queue Builder" and "Metrics Baseline" already read `engine_results.json` for that run | `401b09d` (caught and fixed in the same change, before merge) | FIXED+VERIFIED (real run confirms SSRF entries rank #1-2 in `hunter_queue.md`) |
| 19 | `live_host_probing.sh` | 221 candidate subdomains, DNS resolved: 0 — pipeline ran entirely starved | `dnsx` returning 0 with no fallback | `b6c34c4` | FIXED+VERIFIED (75/114 resolved via `dig`/`getent` fallback on the confirming run) |
| 20 | `live_host_probing.sh` | httpx found only ~2-14 live hosts when DNS resolved 75 | Recovery/seeding logic only ran when `live.txt` was completely EMPTY, not when it was merely sparse | `11ba302` | FIXED (unverified per this ledger — check next run's `live_hosts` count against `dns_resolve`'s `resolved=` count) |
| 21 | Content Discovery `common.txt` fallback (Gap D) | Smart-fuzzing EMPTY_VALID (`status=empty` in phase JSON) still triggered SecLists `common.txt`, undoing target-aware selection | Consumer only checked `! -s fuzzing/discovered.txt` and ignored `meta/phases/smart_fuzzing.json` | (this commit) | FIXED (unit-tested; live verification pending next Actions run) |

**Not yet in this table:** the pre-2026-09-13 commit history (the
"chore: stage ... / fix(#N)" era, ~150+ commits) has its own real fixes
(scope fail-closed, secret redaction before LLM calls, VHost SNI,
IDOR/GraphQL soft-classification) that predate this ledger and haven't
been individually re-verified against current code. If you're touching
`scripts/` files from that era, check `git log --follow <file>` before
assuming a fix from that period is still intact — this ledger's
`FIXED+VERIFIED` claims only cover what's listed above.

---

## 3. Open gaps — named, not vague, ordered by real priority

Numbering matches the Notion master doc's own gap list (§51) where
applicable, so cross-referencing stays possible.

| Gap | What's actually wrong | Why it matters more than a new engine |
|---|---|---|
| **D** | ~~common.txt fallback ignored phase status~~ **CLOSED** — see bug #21 / Gap D evidence | Consumer now uses `fallback_gate.py` |
| **E** | `response_diff.py` doesn't store the actual response body — length/status/content-type only | Every "SPA fallback" or "identical content" claim is inferred, never directly checked |
| **F** | Response classification is still coarse (status/length/content-type) | No `WAF_BLOCK` / `SPA_CATCHALL` / `AUTH_REQUIRED` / `SERVER_ERROR` / `REAL_CONTENT` split — a differential result can't yet distinguish "found a WAF" from "found content" |
| **I** | ~~Access-Control and Open-Redirect run BEFORE parameter_intelligence.json~~ **CLOSED** — param intel runs after Content Discovery / before AC+OR; OpenRedirectEngine consumes the map (fallback to vocabulary remains) | See Gap I evidence below |
| **K** | No explicit lower bound on what counts as evidence for WAF/header/origin-based checks | A bare status-code change can still read as a signal in some paths |
| **L** | "Open scope" mode (no `scope.txt`) continues silently with a warning | Should require an explicit `AUTHORIZED_OPEN_SCAN=true`-style acknowledgment, not an implicit default |
| **new** | Nuclei error rate has been stuck at 42-45% across every run reviewed (#96-#99) and has never been investigated, only reported | Directly limits Nuclei's own coverage; nobody has looked at WHY yet |
| **new** | `Arjun`/`Corsy` findings have been 0 on every run reviewed | Unlike Dalfox (bug #12, confirmed broken), no root cause confirmed yet — could be genuinely finding nothing, or silently failing like Dalfox was; unverified either way |
| **new** | Collected URL count swings wildly run to run on the same target (37,207 → 5,010 → 1,641 → 97,361) | Almost certainly external (Wayback/gau API instability), but never confirmed — and it directly determines how much data `pattern_predictor.py`/`parameter_intelligence.py` have to work with |

---

## 4. How phases actually serve each other (the "why", not just the "what")

1. **DNS/Live/URL gates exist so everything downstream fails LOUD, not
   quiet.** Bug #19 (DNS collapse to 0) is why these gates exist at
   all — before them, a starved run looked identical to a healthy one.
2. **parameter_intelligence.json should be the single param source for
   every engine that needs one — it currently isn't.** SSRF reads it;
   Access-Control and Open-Redirect still don't (open_redirect_engine.py
   parses vocabulary.json at the word level, access_control_engine.py
   uses a fixed mutation list unrelated to parameters at all). This is
   the highest-value "old thing to fix" left, because it's the same
   shape of fix that already worked for SSRF.
3. **pattern_predictor.py's output (predicted_paths.json) is currently
   single-purpose (feeds wordlist_builder.py only), but was designed
   engine-agnostic on purpose.** The same "resource_seen_in/
   action_seen_in" evidence structure could generate access-control
   candidates (predicted admin-shaped paths) and open-redirect
   candidates (predicted param names from the target's own URL
   grammar, not a fixed list) — this was the ORIGINAL ask that led to
   building pattern_predictor.py in the first place, and hasn't been
   finished.
4. **Signal Precision (metrics.json) is the only number that should
   ever be used to claim "this got better."** Every other measure (test
   count, lines of code, number of engines) has been shown in this
   ledger to be a bad proxy for that — see bug #13/#14 and #15, all of
   which had 100% passing tests at the time they were live false
   positives.
5. **The Hunter Queue is the actual product.** Everything above it is
   infrastructure. If a change doesn't make `hunter_queue.md` shorter,
   more accurate, or catch something on a NEW target it wouldn't have
   caught before, it isn't the highest-priority thing to build next,
   regardless of how clean it is in isolation.

---

## 5. Process rules (earned the hard way — see the bug/lesson each one cites)

1. **Grep before building.** Bug #10 (duplicate IDOR engine) and the
   SSRF OOB adapter (this project nearly hand-rolled Interactsh's
   crypto protocol before discovering a working integration already
   existed in the same workflow file) both cost a full rebuild. Before
   writing a new engine, script, or verification mechanism: `grep -rn`
   the workflow and every `scripts/`/`pipeline/` file for the
   capability you're about to build.
2. **A new step must run BEFORE whatever consumes its output, not just
   before the workflow ends.** Bug #18. Passing tests do not catch
   this — only reading the actual step order in the YAML does.
3. **"All tests pass" is not "verified."** Bugs #3, #8, #13, #14, #15
   each had passing unit tests while being live false positives on
   real data. A fix is `FIXED+VERIFIED` in §2 only after a real run's
   artifact (not a mock) confirms it.
4. **When a fix touches a shared resource used by multiple sources
   (Wolf + vocabulary + predictions; Arjun + Dalfox's shared
   AUTH_ARGS), check EVERY consumer, not just the one you're looking
   at.** Bug #12 and #17 are both "one shared thing, two different
   real needs, nobody checked the second one."
5. **Update THIS FILE in the same commit/session as the fix.** Not
   after. Not "later." A fix without a ledger entry is functionally
   invisible to the next session.
6. **Verify a number against the record in the digits it was sent in.**
   Every number that reaches the owner is written in Arabic-Indic digits
   (٢٧٩٠٢, ٢٣٠٠), and every search anyone runs is in ASCII, so a search
   for `2300` does not match the message that carried it. On 2026-12-17
   that made "2,300 endpoints, 3,230 parameters" look unsourced when a
   lane had counted both from the artifact twenty minutes earlier. Search
   the record in the digits it was written in, and name what a number
   counts in the same sentence that gives it - `meta/parameters.jsonl`
   holds parameters, `urls/params.txt` holds URLs that carry them, and
   the two names suggest the opposite.

---


### Gap D evidence (2026-09-30)

- **Wrong:** Content Discovery Fuzzing fell back to SecLists `common.txt` whenever `fuzzing/discovered.txt` was empty, including when smart-fuzzing wrote `meta/phases/smart_fuzzing.json` with `"status":"empty"` (EMPTY_VALID).
- **Change:** `pipeline/smart-fuzzing/fallback_gate.py` decides allow/skip; workflow calls it before common.txt; statuses `empty`/`ok` → skip; `error`/`skipped*`/`cancelled`/missing/malformed → allow.
- **Tests:** `pipeline/smart-fuzzing/tests/test_fallback_gate.py` (12 cases) — all passed.
- **YAML:** minimal consumer change only in Content Discovery Fuzzing step (no job/trigger/order redesign).
- **Limitation:** FIXED until a live Actions run log shows `skipping common.txt fallback (Gap D)` or `gate=error` as appropriate; mark FIXED+VERIFIED after that.



### Gap I evidence (2026-10-01)

- **Wrong:** `parameter_intelligence.py` ran only inside the SSRF step
  (late in the workflow). Access-Control and Open-Redirect therefore
  never saw real endpoint→parameter pairs and used weaker candidate
  sources (response_diffs path mutations / vocabulary host guesses).
- **Change:**
  1. Workflow: new "Parameter Intelligence" step immediately after
     Content Discovery Fuzzing and before Access-Control / Open-Redirect.
  2. Removed the late generation call from the SSRF step (SSRF still
     consumes the file).
  3. `OpenRedirectEngine` accepts `parameter_map`; prefers real
     endpoints that already expose redirect-like params; falls back to
     pre-Gap-I vocabulary path when the map is empty.
  4. `run_open_redirect.py` loads `detection/parameter_intelligence.json`
     and injects it (same pattern as SSRF).
- **Tests:** existing open-redirect suite + 2 new cases
  (`test_parameter_intelligence_prefers_real_endpoints`,
  `test_parameter_intelligence_empty_falls_back_to_vocabulary`); full
  `pipeline/detection/tests` = 107 passed.
- **Limitation:** FIXED (unit-tested). Live FIXED+VERIFIED only after a
  zero-track-hunter run shows Parameter Intelligence before AC/OR and
  open-redirect candidates sourced from parameter_intelligence when the
  map is non-empty. Access-Control still does not yet expand candidates
  from the map (path-mutation engine); map is available on disk for a
  follow-up if triage shows need.



### Port scan empty-with-live-hosts (2026-10-01 study)

- **Observation:** Runs #100 (capital.com) and #101 (superdrug.com) both had
  live hosts (126 / 98) and `live/ports.txt` line count **0**.
- **Root cause (evidence):** `logs/naabu.log` on both runs:
  `FTL Could not run enumeration: no valid ipv4 or ipv6 targets were found`
  (repeated). Port Scanning step used **Tor-only** `proxychains4 naabu -l`
  on hostnames (`all_subs.txt`). Classification: **TOOL/NETWORK ERROR**,
  not TRUE EMPTY and not "port discovery absent from workflow".
- **Why it mattered:** Downstream treated empty ports as no non-standard
  services; health report did not flag ports as ERROR; enrich-from-ports
  path never ran.
- **Change (same session):**
  1. Prefer `subdomains/resolved.txt` as naabu input when non-empty.
  2. **DIRECT-first** naabu, then Tor fallback (same pattern as ASN CIDR path).
  3. Phase status `meta/phases/port_scan.json` with OK | EMPTY | ERROR | NOT_RUN
     so ERROR ≠ EMPTY.
- **Verification:** unit/YAML only until next zero-track completes with
  non-empty ports or explicit ERROR without silent empty. Mark
  FIXED+VERIFIED after live log shows DIRECT attempt and truthful status.
- **Related open:** Nuclei ~42.8% error rate (health report #101) remains
  open investigation — not fixed here. Arjun 0 / Corsy 0 on #101 may be
  true empty or silent failure; capital #100 had 6 arjun lines — target-
  dependent, not uniformly zero.


### Port scan classification gaps after 28dd077 (2026-10-02)

28dd077 fixed the **primary root cause** (Tor-only hostname path) but left
classification holes:

1. **Exit codes discarded** (`|| true`) — timeout (124) with ports=0 could
   classify as EMPTY instead of ERROR.
2. **FTL matched against shared `logs/naabu.log`** — ASN path also appends
   there; false ERROR/EMPTY risk.
3. Tor fallback still keyed on `ports==0` (acceptable) but status did not
   distinguish DIRECT failure vs legitimate empty without FTL text.

**Follow-up fix:** dedicated `logs/naabu_portscan.log`, preserve DIRECT_RC/TOR_RC,
classify ERROR on non-zero exit or FTL in portscan-only log; ports>0 → OK;
else clean exit 0 → EMPTY. Synthetic tests: `scripts/tests/test_port_scan_status.sh`.

**Live:** #103 on 28dd077 still in_progress / no post-fix artifacts at time of
write → **LIVE VERIFICATION PENDING** (not VERIFIED).


## 6. What "next" actually means right now

Per §3, the highest-leverage NOT-YET-DONE items, in order:
1. ~~Gap D~~ **DONE**: `fallback_gate.py` + Content Discovery step.
2. ~~Gap I~~ **DONE** (this session): parameter_intelligence before AC/OR;
   OpenRedirectEngine consumes the map. Access-Control still primarily
   uses response_diffs (path mutations); map is available for future AC
   enrichment.
3. ~~Port scan Tor-only empty~~ **FIXED (unverified live)** this session —
   DIRECT-first + resolved input + phase status ERROR≠EMPTY.
4. Nuclei's 42-45% error rate (confirmed 42.8% on #101 health report) —
   tool is running; high request errors — incomplete coverage, not clean.
5. Arjun/Corsy: not uniformly zero (#100 capital had 6 arjun lines; #101
   superdrug 0) — investigate before assuming silent failure.
6. Manual triage of existing hunter_queue items still valuable (takeovers,
   CORS-CRITICAL, oEmbed SSRF candidate).

**Do not start a new engine (XSS, SQLi, IDOR-multi-session, etc.)
before these.** That was the mistake §61 of the Notion doc warns about
by name, and this ledger's own bug list is the evidence for why.


### Final repair — Port Scan follow-up (2026-10-02)

**#103 evidence (SHA 28dd077, nuva.finance):** phase=`ERROR`, ports=0, FTL on
DIRECT+Tor with valid `resolved.txt` (6 hosts). Classification honest;
discovery still blocked. Health report did not flag port ERROR.

**cd536a1:** (1) dnsx `-a -resp-only` pre-resolve → feed IPs to naabu;
(2) if still 0, one DIRECT pass without `-exclude-cdn`; (3) Pipeline Health
prints explicit warning when `port_scan` phase is ERROR.

**Status:** FIXED — LIVE VERIFICATION PENDING (need ZT on cd536a1+).
Synthetic classification tests still pass (1491f1f suite).



### Campaign — Port discovery VERIFIED + Nuclei input (2026-10-02)

**#106** (SHA 963ba62, nuva.finance): Port scan **OK** — 8 IPs via dig/getent/live,
14 open host:port pairs, phase OK, health "Port scan OK". Closes discovery FTL
seen on #100–#104 for this path.

**Nuclei #106:** error_rate 41.6% (hosts=12, ~32k errors / ~78k requests). Log:
unresponsive "no address found" / port closed on http + IP targets. Health
already DEGRADED. Follow-up commit filters nuclei input to hostname HTTPS and
writes meta/phases/nuclei.json (PARTIAL when error_rate≥40).



### #108 harvest + Nuclei Tor gate (2026-10-02)

**#108** (7279d32, nuva.finance): ports=26 OK; nuclei input 6 hosts; DNS
pre-check kept 6; light skipped pass 2/3; **Tor fallback still ran** on
findings=0 → step timeout 40m; error_rate 52.1%; phase **PARTIAL**
synthesized by health (`synthesized_after_timeout=true`).

**Fix:** skip Tor nuclei fallback in light; in normal require DIRECT
coverage pct>=80 and error_rate<35 before Tor.

**Limitation:** high nuclei error_rate on hosts that flake mid-scan
("no address found" / i/o timeout) remains target/network behavior;
must stay PARTIAL/DEGRADED, not CLEAN.


### #109 LIVE VERIFIED — Nuclei Tor gate (2026-10-02)

**#109** (8e237ee): Port OK ports=29. Nuclei: skip pass 2/3 + **skip Tor**
confirmed in logs; step completed success ~32m (no 40m timeout);
phase PARTIAL written in-step (findings=0, error_rate=52.3, coverage 67%).
Health DEGRADED correctly.

**Limitation retained:** ~52% nuclei errors on nuva flaky hosts mid-scan
("no address found" / i/o timeout) — not treated as clean.

**Next:** Arjun DIRECT-first + phase ERROR on AttributeError (#108 evidence).


### #110 Arjun LIVE VERIFIED + export v1 (2026-10-02)

**#110** (987d88c, nuva.finance): port_scan OK ports=15; arjun phase=PARTIAL
params=4 with tool errors still in log (upstream AttributeError); Health flag
"Arjun phase=PARTIAL — Do not treat parameter discovery as clean." Nuclei
PARTIAL error_rate=51.8%. Smart fuzz / OR / SSRF EMPTY_VALID intact.

**Reliability foundation for critical stages considered closed** with known
limitations documented (flaky-host nuclei errors; arjun upstream bug).

**Next:** meta/engine_health.json + meta/target_profile.json written at health
step (schema v1) for stable downstream export — live verify on next run.


### #111 export LIVE VERIFIED + hosts.jsonl (2026-10-02)

**#111** (a1cfe2f): meta/engine_health.json + meta/target_profile.json present and
consistent with phases (port OK 25, arjun PARTIAL, nuclei PARTIAL 51.9%, overall
DEGRADED). Protected fixes intact.

**Next:** meta/hosts.jsonl additive host surface model from live/verified/ports/resolved.


### #112 hosts.jsonl LIVE VERIFIED (2026-10-02)

**#112** (057aa91): hosts.jsonl=20 structured hosts; ports=19 OK; arjun PARTIAL;
nuclei PARTIAL 52.3%; export engine_health+target_profile intact. No regression.

**Next:** meta/observations.jsonl LEAD/SIGNAL/HEALTH rows from arjun/nuclei/smart_fuzz/phases.


### Surface model urls/endpoints/parameters (2026-10-03)

Additive export in `scripts/write_pipeline_exports.py`:
- meta/urls.jsonl (cap 5000 from urls/all.txt)
- meta/endpoints.jsonl from detection/parameter_intelligence.json
- meta/parameters.jsonl (per-endpoint + global hints)

Does not re-parse discovery; reuses Gap I parameter intelligence artifact.
Local synthetic test passed. Live verify pending after #114 completes.


### Export vocabulary + relationships (2026-10-03)

**Code:** meta/vocabulary.json from smart-fuzzing vocabulary (schema
bugbountyci.vocabulary.v1); meta/relationships.jsonl lightweight edges
(HOST_HAS_PORT, HOST_HAS_URL, ENDPOINT_HAS_PARAMETER). Unit test
tests/test_write_pipeline_exports.py passes.

**Live:** pending after #114 harvest; tip includes surface model exports.


### #114 observations LIVE VERIFIED (2026-10-03)

**#114** (a1bcb54): write_pipeline_exports ran successfully. Port OK 13;
hosts.jsonl=18; observations.jsonl=12 (arjun LEADs + phase health);
engine_health+target_profile present. Nuclei PARTIAL 54.4%; Arjun PARTIAL.
No GA 21k regression.

**Still pending live on tip:** urls/endpoints/parameters, vocabulary,
relationships, response_clusters (#115/#116).


### #115 surface+vocab+relationships LIVE VERIFIED (2026-10-03)

**#115** (92e1885): ports=20; hosts=20; observations=10; urls=1586;
endpoints=24; parameters=42; vocabulary=1500; relationships=1037.
response_clusters pending #116.

### Tip pushed + #116 response_clusters LIVE + #117 started (2026-10-03)

**Push:** c721d1f (then d66514a docs) on main — V1–V4 tip landed.
**#116 harvest (token):** response_clusters.json schema bugbountyci.response_clusters.v1
present; clusters=0 because response_diffs.json was empty [] — truthful EMPTY,
not ERROR. Port OK 22; hosts 22; urls 838; endpoints 16; parameters 30;
vocabulary 1500; relationships 1004; observations 11; engine_health DEGRADED
(Arjun+Nuclei PARTIAL). recon_export not on #116 (pre-tip).
**#117:** workflow_dispatch on c721d1f target=nuva.finance authorized_open_scan=true
— queued then in_progress (validates Gap L + tip contracts live).

### V2 RELEASED — #118 LIVE (2026-10-03)

Run **37103828216** / admin.shopify.com / SHA a1e0d7a / success.
- recon_export.v1 schema + artifact index including ranking/outcome
- response_ranking.v2: REDIRECT=1, waf_dominated=false
- strategy_outcome.v3: useful_signals=1, recommendation=continue_target_aware
- response_clusters: 1 REDIRECT
- target_profile smart-fuzzing v2: Cloudflare, cdn_or_edge
- hunter_queue: INTERESTING entry with (REDIRECT) classification
- Arjun phase=ERROR (crash) not emptied — health DEGRADED truthful
- Port OK 3074; relationships 987 including URL_TO_RESPONSE_CLASS

### V3 tip (post-V2)
- wordlist_builder adapts wolf cap from .previous_snapshot/strategy_outcome.json when waf_rate>=0.5
- snapshot step copies strategy_outcome.json for next run
- relationships: JS_TO_API (swagger/graphql), HOST_TO_ENDPOINT

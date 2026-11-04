# AUDIT/DATA_FLOW_TRACE.md

**HEAD:** `1cc20ea`

## 1. Target configuration flow

```
workflow input / env TARGET
  → verify authorized scope step
  → written/consumed as env across steps
  → resolve_target_domain(results_dir) / meta/target_profile.json (exports)
  → in_scope_url(..., fail_closed=True) in engines (AC, Smart403, SSRF, OR, hunter filter)
```

**Invariant:** empty target + fail-closed ⇒ no active AC candidates (by design).

## 2. Surface expansion flow

```
Subdomain enum + ASN/CIDR
  → live/live.txt (httpx)
  → ports + TLS SAN absorb → may add hosts same-run
  → urls/all.txt (gau/wayback/katana/...)
  → JS endpoints / secrets candidates
  → smart-fuzzing response_diffs.json
  → blocked_surface.jsonl
  → Access-Control candidates (mutations of blocked URLs)
  → Smart 403 techniques on blocked URLs
```

## 3. Example record traces (illustrative contracts)

### A. In-scope blocked URL → AC LEAD (not auto-confirm)

1. Source: `smart-fuzzing/response_diffs.json` entry `{url: https://api.target.com/admin, status:403, ...}`  
2. AC `generate_candidates` mutates path; **filters** with `in_scope_url` for TARGET.  
3. `detect()` compares baseline vs probe → LEAD max; empty 308 / 404 / 429 → **NOISE** (`65be6a4`).  
4. `verify()` may promote HIGH_SIGNAL only if stable, non-redirect, substantial non-generic body.  
5. Hunter queue loads evidence; **OOS hosts dropped** (`1cc20ea`).  
6. Metrics counts classification; clusters DUPLICATE by host/class/length.  
7. `final_report.md` references metrics + surfaces — does not invent vulns.

### B. Out-of-scope host (Vimeo on Cloudinary run) — required rejection path

1. If OOS URL appears in `response_diffs.json` (contamination upstream).  
2. AC `generate_candidates` must drop when TARGET=cloudinary.com.  
3. Hunter `_filter_oos_and_demote` must drop if still present.  
4. Final report must not list as in-scope finding.  

**Remaining residual risk:** any engine that writes findings **without** calling `in_scope_url` can still reintroduce OOS until that producer is audited. Priority: every writer to `detection/` and `triage/`.

### C. GitHub exposure provider error

1. `run_github_exposure_slice.py` without token → NOT_CONFIGURED.  
2. HTTP 401 → provider_status ERROR (not COMPLETED_ZERO).  
3. Phase JSON should reflect ERROR/PARTIAL aggregate.

## 4. Aggregation points (loss / merge risks)

| Aggregator | Reads | Risk if wrong |
|------------|-------|----------------|
| `write_pipeline_exports.py` | phases, live, urls, disclosure, … | wrong overall health |
| `metrics_builder.py` | engine_results + response_diffs | precision / cluster lies |
| `hunter_queue_builder.py` | many loaders | OOS or demotion gaps |
| `run_rrp_triage_bundle.sh` | desks + gates | missing surface = operator blind |
| `build_run_final_report.py` | meta + triage + metrics | incomplete rollup only (by design) |

## 5. Schema / contract notes

- Export validator (`validate_pipeline_exports.py`) checks required meta files; JSONL up to 50k rows.  
- Soft-fail in workflow means FAIL text can appear while job is green — operators must read logs.  
- Classification enums differ slightly between smart-fuzzing (`INTERESTING`/`DUPLICATE`) and detection framework (`LEAD`/`HIGH_SIGNAL`/`NOISE`).

## 6. What this audit session did **not** re-trace live

Binary artifacts from Cloudinary runs #194–#196 were not re-downloaded in this session. Historical contamination findings remain **investigation priorities** validated against current code paths above.

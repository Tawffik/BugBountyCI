# AUDIT/BUG_CATALOG.md

**HEAD:** `1cc20ea`  
**Legend:** OPEN = still a risk in code/ops · MITIGATED = code fix on HEAD · HISTORICAL = observed on older runs · PARTIAL = improved but not fully closed

| ID | Severity | Issue | Evidence / locus | Status on HEAD |
|----|----------|-------|------------------|----------------|
| B01 | P0 | Scope contamination (e.g. Vimeo results on Cloudinary target) | AC/hunter historically; upstream diffs may still list OOS | **PARTIAL** — AC generate_candidates fail-closed; hunter OOS filter (`1cc20ea`); not every producer guaranteed |
| B02 | P0 | AC HIGH_SIGNAL on empty 308 / 404 / 429 | Audit #196 `.env` → 308 empty | **MITIGATED** — `access_control_engine.py` detect/verify (`65be6a4`) + tests |
| B03 | P0 | Smart 403 LEAD on SPA/calib 403→200 | Large HTML ~1.7MB patterns | **MITIGATED** — `is_interesting` calib/SPA/empty redirect (`65be6a4`) |
| B04 | P0 | Early Step Summary HEALTHY vs late DEGRADED | Zero Track #167 class | **MITIGATED** — `sync_pipeline_health_md.py` post-export note |
| B05 | P1 | Export JSONL only validated first 3 lines | `validate_pipeline_exports.py` old behavior | **MITIGATED** — full-row scan cap 50k |
| B06 | P1 | Metrics: many DUPLICATE, zero clusters | Run #196 style | **MITIGATED** — host+class+length clusters (`1cc20ea`) |
| B07 | P1 | Admin login 200 ranked as strong lead | Hunter queue admin-nightly style | **MITIGATED** — demote to RESEARCH_CONTEXT |
| B08 | P1 | GitHub 401/422 reported as empty success | Provider honesty | **PARTIAL** — `run_github_exposure_slice.py` encodes ERROR; depends on workflow always using this script + token present |
| B09 | P1 | historical_pivot always `ok` | write_pipeline_exports enrich | **MITIGATED** — status from counts |
| B10 | P1 | Disclosure SPA/WAF/429 as content leads | classifiers / archive | **PARTIAL** — classify + exposure desk matchers; residual depends on all call sites |
| B11 | P2 | Endpoint provenance OBSERVED vs GENERATED mixed priority | pattern_predictor / predicted paths | **OPEN** — needs explicit status field on all endpoint rows |
| B12 | P2 | Duplicate step name in workflow (blocked_surface twice) | steps 042–043 | **OPEN** — cosmetic/ops confusion |
| B13 | P2 | Legacy workflows still in tree (`01.yml`, Eg hunter) | `.github/workflows/` | **OPEN** — risk of wrong workflow dispatch |
| B14 | P1 | Not all engines attach scope_status metadata on each result row | audit §4 required fields | **OPEN** — helpers exist; uniform annotation not universal |
| B15 | P2 | Final report is aggregation-only | `build_run_final_report.py` | **BY DESIGN** — not a full finding dossier yet |
| B16 | Ops | LIVE_VERIFIED of HEAD on authorized target | requires Actions run | **OPEN** — external action |

## Root-cause themes (not single-line bugs)

1. **Soft-fail culture** preserves partial runs but invites “green job = good recon” misread.  
2. **Multiple classification taxonomies** (fuzz INTERESTING vs engine LEAD).  
3. **Upstream OOS URLs** in shared inventories defeat single-point filters if any consumer skips scope.  
4. **Evidence thresholds** historically weaker than labels suggested (HIGH_SIGNAL ≠ confirmed).

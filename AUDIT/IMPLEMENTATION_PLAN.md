# AUDIT/IMPLEMENTATION_PLAN.md

**Principle:** smallest justified change; test; no architecture rewrite.

## Already implemented on main (do not re-do blindly)

| Item | SHA / note |
|------|------------|
| AC empty redirect / 404 / 429 noise; HIGH_SIGNAL gates | `65be6a4` |
| Smart 403 SPA/calib rejection | `65be6a4` |
| Metrics DUPLICATE clustering | `1cc20ea` |
| Hunter OOS filter + admin login demote | `1cc20ea` |
| final_report rollup + RRP wire | `1cc20ea` |
| Export full JSONL validate; pivot honesty; post-export summary | prior same-day SHAs |
| Exposure Signature Desk | prior same-day |

## Remaining work (ordered)

### R1 — P0 Scope annotation on every detection writer (B01, B14)
- **Files:** each `pipeline/detection/*_engine.py` writers; smart-fuzzing emit path; any script writing `triage/*.jsonl` findings.  
- **Change:** attach `root_target`, `scope_status`, `scope_reason` via shared helper from `pipeline/scope.py`.  
- **Test:** OOS URL cannot appear in engine_results evidence list.  
- **Risk:** medium (touch many writers) → one engine per PR.

### R2 — P0 Upstream OOS purge at response_diffs / blocked_surface write (B01)
- **Files:** producer of `response_diffs.json`, `build_blocked_surface` scripts.  
- **Change:** filter OOS before write, not only at AC consume.  
- **Test:** fixture with mixed hosts → file contains only in-scope.  

### R3 — P1 GitHub slice always authoritative phase (B08)
- **Files:** workflow step invoking GitHub recon; `run_github_exposure_slice.py`.  
- **Change:** ensure phase JSON path always used; surface 401 in GATE/health flags.  
- **Test:** unit with mocked 401.  

### R4 — P1 Endpoint provenance field (B11)
- **Files:** pattern_predictor, URL exporters, hunter loaders.  
- **Change:** `discovery_status` enum OBSERVED|HISTORICAL|GENERATED|…  
- **Test:** GENERATED not sorted above OBSERVED without explicit flag.  

### R5 — P2 Workflow hygiene (B12, B13)
- Rename duplicate blocked_surface step; mark legacy workflows `workflow_dispatch` only / document do-not-use.  

### R6 — Ops LIVE_VERIFIED (B16)
- One authorized run on HEAD; attach run id to ledger; compare metrics clusters, OOS absence, health sync block.

## Explicit non-goals (this plan)

- Reintroducing bulk Nuclei  
- Auto-CONFIRMED  
- SI→Hunter automatic promotion  
- Destructive testing  
- Full browser two-account suite (separate program)

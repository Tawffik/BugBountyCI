# Final Regression & Data-Flow Audit — 2026-11-04

**HEAD:** `3eb3dcf` (+ this isolation fix commit if merged)  
**Method:** Full offline pytest + static path checks + data-flow review of R1–R5 changes  
**LIVE Actions run:** not executed in this session (authorized target required)

## 1. Verdict

| Claim | Status |
|-------|--------|
| Offline regression suite | **425 passed** (after test isolation fix) |
| Known P0 evidence bugs (308 empty, SPA 403, OOS hunter) | **Guards present in code** |
| R1–R5 wiring intact | **Static checks OK** |
| End-to-end LIVE_VERIFIED on Actions | **NOT DONE** |

**Honest completion status:** **IMPLEMENTATION COMPLETE — VALIDATION INCOMPLETE** (offline green; no authorized live run on this SHA).

## 2. Data-flow integrity (current contracts)

```
TARGET / meta/target_profile
  → recon (live, urls, js)
  → response_diff  [R2: filter OOS → meta/scope_rejections.jsonl]
  → blocked_surface [R2: filter OOS before write]
  → AC / Smart403 / SSRF / OR  [Evidence.to_dict + scope; AC fail-closed candidates]
  → engine_results / metrics [DUPLICATE clusters]
  → hunter_queue [OOS drop; admin login demote; GENERATED demote]
  → write_pipeline_exports [endpoints discovery_status OBSERVED|PASSIVE|GENERATED]
  → validate exports / sync post-export health
  → RRP: GATE_0, desks, EASY_WINS, final_report
  → redact + artifact upload
```

GitHub: `run_github_exposure_slice` writes **ERROR/PARTIAL/EMPTY_VALID/OK** to `github_exposure_slice` **and** `github_recon` phases (401 ≠ empty success).

## 3. Bugs found in this final pass

### NEW (introduced by R2 + tests interaction) — FIXED in this commit
- **AC `test_against_real_superdrug_fixture` order-dependent failure:** prior tests left `TARGET=example.com`; `response_diff` subprocess inherited `PYTHONPATH` + wrong TARGET → all superdrug rows rejected → 0 AC candidates.  
  **Fix:** pass `env TARGET=superdrug.com` into response_diff subprocess; pop TARGET in more test finallies.

### PRE-EXISTING test drift — FIXED in this commit
- **SSRF OOB label test** expected old md5(url|param|ssrf|ssrf-v1) as fire label; engine now uses unique per-fire label + `stable_key`. Test updated to assert stable_key + unique label.

### NOT regressions (still residual by design)
- Scope annotation not on every non-detection writer (e.g. some JS text lists).
- Soft-fail `|| true` still means Actions **success** ≠ quality.
- LIVE_VERIFIED still required for Cloudinary-class contamination proof on live artifacts.

## 4. Static checklist (HEAD code)

- [x] AC `_redirect_empty_noise` / 404-429 NOISE  
- [x] Smart403 calib/SPA rejection  
- [x] `filter_urls_in_scope` in response_diff + blocked_surface  
- [x] Hunter `_filter_oos_and_demote`  
- [x] GitHub phase mirror `github_recon.json`  
- [x] Single Priority host / blocked_surface workflow step  
- [x] Legacy 01.yml / Eg-hunter under `_legacy_disabled`  
- [x] discovery_status on predictions + endpoints export  
- [x] No broken multi-line printf in github_recon workflow block  

## 5. Recommended next op

1. Merge this isolation fix.  
2. Dispatch **one** authorized Zero Track run on tip SHA.  
3. Inspect artifact: `scope_rejections.jsonl`, `github_recon` phase, `endpoints.jsonl` discovery_status, `hunter_queue.md` hosts, post-export Step Summary.  
4. Record run id in ledger + Notion FCC as LIVE_VERIFIED.

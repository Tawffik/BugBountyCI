# AUDIT/TEST_AND_VALIDATION_PLAN.md

## 1. Automated (offline) — run on every change

```bash
PYTHONPATH=scripts:pipeline:. python3 -m pytest \
  tests/ \
  pipeline/detection/tests/ \
  -q --tb=line
```

**Critical suites for scope/evidence:**

| Suite | Guards |
|-------|--------|
| `test_access_control_evidence_p0.py` | empty 308, OOS candidates |
| `test_smart_403_evidence_p0.py` | SPA/calib |
| `test_hunter_queue_scope_filter.py` | Vimeo drop, admin demote |
| `test_metrics_duplicate_clusters.py` | DUPLICATE clusters |
| `test_validate_pipeline_exports.py` | full JSONL rows |
| `test_sync_pipeline_health_md.py` | post-export overall |
| `test_build_run_final_report.py` | rollup files |

## 2. Integration scenarios (map to acceptance)

| Scenario | How to validate |
|----------|-----------------|
| A Normal | Authorized Actions run; GATE_0 + final_report + metrics present |
| B Empty | Target with no live hosts → EMPTY/STARVED not HEALTHY silent |
| C Partial engine failure | Force missing token / soft-fail; overall PARTIAL/DEGRADED; other engines files exist |
| D Invalid JSON | malformed response_diffs → AC RuntimeError / metrics integrity flag |
| E Scope | Synthetic OOS in diffs → absent from hunter + AC candidates |
| F Repeat run | distinct TIMESTAMP dirs; no cross-run merge in single artifact |
| G Report integrity | every final_report surface flag matches file presence |

## 3. LIVE_VERIFIED checklist (ops)

1. Run on HEAD SHA against **authorized** target only.  
2. Record `github.run_id`.  
3. Download artifact; confirm:
   - no foreign apex in `hunter_queue.md` / AC evidence  
   - `likely_duplicate_clusters` non-empty if DUPLICATE counts high  
   - Step Summary contains **Post-export health**  
   - `triage/final_report.md` exists  
4. Update `docs/ENGINEERING_LEDGER.md` + Notion FCC with run id.

## 4. Definition of done (honest)

**FULLY VERIFIED** requires offline green **and** LIVE_VERIFIED checklist.  
Without live run: at most **IMPLEMENTATION COMPLETE — VALIDATION INCOMPLETE** for code fixes already merged.

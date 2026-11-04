# AUDIT/REPOSITORY_MAP.md

**Date:** 2026-11-04  
**HEAD inspected:** `1cc20ea` (main)  
**Method:** Source tree + workflow YAML + script/pipeline imports (no runtime GH Actions run in this audit session)

## 1. What the project is

BugBountyCI (operator name **Zero Track**) is a GitHub Actions–centered reconnaissance and signal-collection pipeline. It discovers attack surface for an **authorized** target, runs multiple passive/active engines, writes intermediate artifacts under `results/<TIMESTAMP>/`, and produces operator triage surfaces (`triage/GATE_0.md`, `EASY_WINS.md`, `final_report.md`, etc.).

It is **not** an auto-exploitation agent and contracts in code/docs enforce:

- No automatic SI → Hunter promotion as CONFIRMED  
- Bulk Nuclei templates largely NOT_RUN / moved by policy  
- Scope fail-closed helpers in `pipeline/scope.py`

## 2. Top-level layout

| Path | Role |
|------|------|
| `.github/workflows/zero-track-hunter.yml` | **Primary entry** (~5378 lines, ~81 named steps) |
| `.github/workflows/ci-tests.yml` | Offline unit/regression tests |
| `.github/workflows/dorking-optional.yml` | Optional dorking |
| `.github/workflows/self-heal-zero-track.yml` | Self-heal path |
| `.github/workflows/01.yml`, `Eg hunter.yml (2)` | Legacy / alternate (not primary) |
| `pipeline/scope.py` | Shared scope firewall helpers |
| `pipeline/detection/` | Access-Control, Smart 403, SSRF, Open Redirect, Hunter queue, metrics, cloud exposure |
| `pipeline/smart-fuzzing/` | Response differential / ranking |
| `scripts/` | ~92 operator scripts (exports, RRP, desks, GitHub slice, validate, sync health) |
| `config/` | Rules (e.g. `exposure_rules.json`), wordlists |
| `tests/` | Repo-level pytest |
| `docs/` | Engineering ledger, prior audits, RRP docs, schemas notes |
| `results/` | Checked-in sample/historical result trees (not live CI outputs) |

## 3. Main entry points

1. **Human / Actions:** dispatch or push triggers `zero-track-hunter.yml` with `TARGET` (and related env).  
2. **Offline CI:** `ci-tests.yml` → pytest on `tests/` + `pipeline/**/tests`.  
3. **Triage rollup:** `scripts/run_rrp_triage_bundle.sh` (GATE, desks, Easy-Wins, final_report).  
4. **Export/health:** `scripts/write_pipeline_exports.py` → `scripts/validate_pipeline_exports.py` → `scripts/sync_pipeline_health_md.py`.

## 4. Engine modules (detection)

| Module | Path | Downstream |
|--------|------|------------|
| Access Control | `pipeline/detection/access_control_engine.py` | `engine_results`, hunter, metrics |
| Smart 403 | `pipeline/detection/smart_403_engine.py` | findings JSONL, hunter |
| Open Redirect | `pipeline/detection/open_redirect_engine.py` | engine_results |
| SSRF | `pipeline/detection/ssrf_engine.py` | engine_results |
| Cloud exposure | `pipeline/detection/cloud_exposure_engine.py` | hunter |
| Hunter queue | `pipeline/detection/hunter_queue_builder.py` | `detection/hunter_queue.md` |
| Metrics | `pipeline/detection/metrics_builder.py` | `detection/metrics.json` |
| Framework | `pipeline/detection/engine.py` | run_engine orchestration |

## 5. Shared utilities

- **Scope:** `pipeline/scope.py`, `scripts/scope_host.py` — `in_scope_host`, `in_scope_url`, `resolve_target_domain`, fail-closed default.  
- **Classify disclosure bodies:** `scripts/classify_info_disclosure_body.py`.  
- **Exposure desk:** `scripts/run_exposure_signature_desk.py` + `config/exposure_rules.json`.  

## 6. Configuration & secrets (references only)

Workflow references GitHub Actions secrets/vars for tokens (e.g. GitHub code search), Discord webhook, optional proxy. Exact secret names live in workflow YAML; absence is supposed to yield honest NOT_CONFIGURED / ERROR phases (verify per engine).

## 7. Tests

- `tests/test_*.py` — exports, scope, desks, final_report, hunter filter, etc.  
- `pipeline/detection/tests/` — AC, metrics integrity, engines.  
- `pipeline/smart-fuzzing/tests/` — response_diff fixtures (incl. superdrug).  

## 8. Documentation already present

Prior audits in `docs/` (e.g. `FULL_SYSTEM_AUDIT_2026-10-09.md`, `WHOLE_SYSTEM_CAPABILITY_AUDIT_2026-10-09.md`, `ENGINEERING_LEDGER.md`). This `AUDIT/` set is the **2026-11-04 full-system pass** aligned to current HEAD `1cc20ea`.

## 9. Out of scope for “map only”

Runtime proof against live targets requires an authorized Actions run on this SHA; this document does not claim that proof.

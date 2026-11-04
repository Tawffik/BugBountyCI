# AUDIT/WORKFLOW_EXECUTION_MAP.md

**Workflow:** `.github/workflows/zero-track-hunter.yml`  
**Named steps observed:** 81  
**HEAD:** `1cc20ea`

## 1. Logical stage groups (execution order)

```
Checkout / toolchain / env / scope verify
    → Subdomain + ASN/CIDR discovery
    → Live probe + quality gate (live)
    → Port scan + TLS SAN absorb
    → URL collection + quality gate (URLs)
    → Archive sensitive probe (early)
    → JS analysis + JS deep
    → Targeted scanners (Dalfox, Corsy, Arjun, …)
    → Information disclosure + source maps
    → AI infra recon + GitHub/VHost/Cloud extended
    → API discovery + content fuzz + parameter intel
    → blocked_surface → Access-Control → Smart 403
    → Open Redirect → security analysis → CMS → screenshots
    → Nuclei (policy-constrained) + Nikto
    → OOB setup → AI agent phases → SSRF → Hunter queue → Metrics
    → OOB check → AI report → counts → diff/snapshot
    → Historical pivot + representation differential
    → Pipeline Health Report → write_pipeline_exports → validate → health sync
    → RRP triage bundle (GATE, desks, Easy-Wins, final_report)
    → Professional report export → Q-bar → redact → upload artifacts
    → optional SARIF / Discord
```

## 2. Critical step details (selected)

### 005 Verify Target Is In Authorized Scope
- **Purpose:** Reject runs without authorized TARGET semantics (workflow-level).  
- **Failure:** Should stop or hard-fail unauthorized targets (confirm exact `exit` in YAML on change).

### 018–022 Recon → Live → Quality Gate Live
- **Outputs:** under `results/$TIMESTAMP/live/` (e.g. `live.txt`).  
- **Downstream:** URL collection, ports, nearly all active engines.  
- **Failure:** Empty live surface → quality gate STARVED/ERROR semantics (operator must not treat as “clean target”).

### 026–027 URL collection + Quality Gate
- **Outputs:** `urls/all.txt` and related.  
- **Downstream:** JS, disclosure, fuzz, archive probes.

### 044–045 Access-Control → Smart 403
- **Inputs:** `smart-fuzzing/response_diffs.json`, `live/blocked_surface.jsonl`, TARGET scope.  
- **Outputs:** detection evidence / smart_403 findings.  
- **continue-on-error:** many detection steps use soft-fail so one engine does not kill the job.

### 059–060 Hunter Queue + Metrics
- **Inputs:** multi-engine evidence files.  
- **Outputs:** `detection/hunter_queue.md`, `detection/metrics.json`.

### 071 Pipeline Health Report
- **Writes:** `meta/pipeline_health.md` and early `GITHUB_STEP_SUMMARY`.  
- **Then:** `write_pipeline_exports.py` (authoritative `engine_health.json`).  
- **Then:** `sync_pipeline_health_md.py` (MD + post-export Step Summary note).  
- **Risk if unordered:** early HEALTHY vs late DEGRADED (historically #167; mitigated by sync).

### 072+ Triage / RRP
- **Scripts:** `run_rrp_triage_bundle.sh` → GATE_0, disclosure/exposure desks, Easy-Wins, `final_report`.  
- **Soft-fail:** bundle best-effort.

## 3. Failure behavior patterns (workflow-level)

| Pattern | Typical handling |
|---------|------------------|
| Tool missing | install step or skip with log |
| Engine exception | `\|\| true` / continue-on-error on many steps |
| Empty surface | quality gate / phase JSON status EMPTY vs ERROR |
| Provider 401/422 | phase status ERROR / PARTIAL (GitHub slice) — not “success zero” when coded correctly |
| Artifact upload fail | end of job; results may still exist on runner |

**Honest rule:** workflow `success` ≠ high-quality findings. Operator must read GATE_0 + engine_health + final_report.

## 4. Parallelism

Most steps are sequential in one job. Independent *logical* engines still share the same job timeline; isolation is via soft-fail and separate output files, not separate jobs.

## 5. Artifacts

Upload steps package `results/$TIMESTAMP` (after redaction). Download is required for deep evidence; Step Summary carries health + early report excerpts.

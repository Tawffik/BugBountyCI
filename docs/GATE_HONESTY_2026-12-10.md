## 2026-12-10 — What the Phase Failure Gate actually checks (run 48495558662)

Read this before quoting any number from a Zero Track run.

Run [48495558662](https://github.com/Tawffik/BugBountyCI/actions/runs/48495558662)
(`workflow_dispatch`, head `84e8fd5`, 07:25:45Z–09:01:19Z, 1h35m30s, 89 steps) went
green on 88 steps and red on `🚦 Phase Failure Gate`.

**The gate is a nine-command exit-code check.** It fails the run when
`results/$TIMESTAMP/logs/phase_failures.txt` is non-empty. Only nine commands in the
whole workflow ever write to that file: `subfinder`, `amass`, `ffuf` (call and its
`jq` parse), three `nikto` lines, and `scripts/nuclei_track_summary.py`. Every other
step is `continue-on-error: true` and reports nothing to it.

On this run the only entry was nikto: `exit 124` (the outer `timeout 90` killing it
per host) on 4 of 22 hosts, 0 findings. The step's own log said
`Time budget (350 s) reached after 4/22 host(s)`. The red was real — nikto measured
nothing — but it was a per-host budget cap, not a phase malfunction, so it fires on
every run that reaches the phase.

**Three numbers from this run that must not be quoted as findings:**

1. `🔢 Count Total Findings` printed **"Total confirmed findings: 64"**. All 64 are
   `AI_ADMIN`, the admin-panel candidates that the AI-recon step itself labels
   "candidates only — SPA routes are NOT confirmed". Every other category was 0
   (injection 0, XXE 0, GraphQL 0, CORS 0, sensitive 0, nuclei NOT_RUN by design).
   The run's headline "confirmed findings" is a candidate count.
2. `📏 Integration quality check` / `📊 Metrics Baseline` reported
   `signal precision: 0.154` and **"effective signal count after clustering: 0
   (vs 62 raw)"**. Triage wrote `auto_confirmed 0, validation_required 0, leads 1,
   observed 70`.
3. `🔎 Content Discovery Fuzzing` (Smart Fuzzing) ended with
   `##[error]Process completed with exit code 1`. Because the step is
   `continue-on-error: true` and it never writes `phase_failures.txt`, **the gate
   passed over a failed phase**. 303 of its 306 raw matches were classified
   DUPLICATE, 0 findings. The cause is now known: the step reads its fallback gate's
   exit code with a bare `x=$(…)` under `bash -e`, and that gate uses exit 1 to mean
   "skip the fallback", so the step killed itself and reported nothing. Fixed
   2026-12-10, and the step now records its own failures where the gate can see them.

One more of the same shape, not a number: `🔄 AI Agent Phase 5: IDOR Testing` logged
`ALL 204 fetch attempt(s) failed` and then reported `IDOR: 0 findings`. That is a
measurement failure printed as a clean result.

**Rule until the gate is widened:** any figure from this pipeline is a *candidate
count*. Label it as one, and check the step log behind it before it reaches a
report, a submission, or the user.

Fixes: the nikto per-host `-maxtime` cap landed on main as `55c307d8`, and the proof run
[48530863011](https://github.com/Tawffik/BugBountyCI/actions/runs/48530863011) came back
89/89 with `phase failure gate: every core tool invocation exited 0`. That cleared this red
without touching the gate. The Content Discovery self-kill above is fixed in
`content-discovery-fix.patch`, so that step can no longer fail in silence. Neither widens
the gate's coverage: items 2 and 4 above, and every step that is `continue-on-error: true`
and writes nothing, stay invisible to it. The candidate-count rule below still stands.

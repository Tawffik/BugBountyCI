#!/usr/bin/env bash
set -euo pipefail
RESULTS_DIR="${1:-${RESULTS_DIR:-.}}"
TARGET="${2:-${TARGET:-}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$RESULTS_DIR/triage" "$RESULTS_DIR/meta"

run_if() {
  local sh="$1"; shift || true
  if [[ -f "$SCRIPT_DIR/$sh" ]]; then
    bash "$SCRIPT_DIR/$sh" "$RESULTS_DIR" "$@" || echo "[rrp] $sh non-zero (ignored)"
  else
    echo "[rrp] skip missing $sh"
  fi
}

run_if run_funnel_gate.sh
run_if run_quality_gate.sh
run_if run_delta_hunter.sh
run_if run_evidence_graph_surface.sh
# Smart dork board before easy wins so easy wins can link it
if [[ -f "$SCRIPT_DIR/run_smart_dork_board.sh" ]]; then
  bash "$SCRIPT_DIR/run_smart_dork_board.sh" "$RESULTS_DIR" "${TARGET:-}" || echo "[rrp] smart_dork non-zero"
fi
run_if run_secrets_review.sh
run_if run_exposure_queue.sh
# Signature desk before Disclosure Desk + Easy-Wins so both consume CONTENT_SUPPORTED
run_if run_exposure_signature_desk.sh
run_if run_disclosure_desk.sh
run_if run_easy_wins.sh
# Auth handoff: content leads + config APIs → operator checklist (no login automation)
if [[ -f "$SCRIPT_DIR/build_auth_handoff.py" ]]; then
  python3 "$SCRIPT_DIR/build_auth_handoff.py" --results-dir "$RESULTS_DIR" --target "${TARGET:-}" \
    || echo "[rrp] auth_handoff non-zero (ignored)"
fi
run_if run_opportunity_board.sh
# High-value manual follow-ups (IDOR write-path, GraphQL BOLA, Magic DNS SSRF, …)
if [[ -f "$SCRIPT_DIR/write_operator_checklist.py" ]]; then
  python3 "$SCRIPT_DIR/write_operator_checklist.py" "$RESULTS_DIR" || echo "[rrp] operator checklist non-zero"
fi
echo "[rrp] triage bundle done under $RESULTS_DIR/triage"

# Operator final rollup (aggregation only — no new active scans)
# ROOT_DIR/RD were previously unset under `set -u` and aborted the bundle here.
if [ -f "$SCRIPT_DIR/build_run_final_report.py" ]; then
  # --steps-json carries the GitHub steps context when the caller has it: the gate's own verdict file is written
  # after this bundle runs, so the steps context is the only place the report can learn the run stopped.
  python3 "$SCRIPT_DIR/build_run_final_report.py" --results-dir "$RESULTS_DIR" --target "${TARGET:-}" \
    ${STEPS_JSON:+--steps-json "$STEPS_JSON"} \
    || echo "[rrp] final_report non-zero (ignored)"
fi

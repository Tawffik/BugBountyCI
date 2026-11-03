#!/usr/bin/env bash
# Exposure Signature Desk — aggregate CONTENT_SUPPORTED leads for operator.
set -euo pipefail
RESULTS_DIR="${1:-${RESULTS_DIR:-results}}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 "$ROOT/scripts/run_exposure_signature_desk.py" \
  --results-dir "$RESULTS_DIR" \
  --repo-root "$ROOT"
echo "[exposure_desk] wrote $RESULTS_DIR/triage/EXPOSURE_SIGNATURES.md"

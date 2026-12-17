#!/usr/bin/env bash
# Late scanners: run ONLY on feed/* built after PI/API/JS/Arjun.
# Stop conditions = empty feed, tool finished list, or the stage's own wall-clock budget.
#
# The budget was added 2026-12-17 for run 50057082301: dalfox sat on this step for 28 minutes with
# nothing inside the stage bounding it, and the only bound was the step's `timeout-minutes: 40`. A kill
# there takes the whole stage with it - no stage result, no phase statement, and a run that reddens at
# the Phase Failure Gate for a reason that is not about the target.
#
# A budget on its own would be the same defect in a new place, so the run is chunked and the chunk is
# the unit of coverage: each tool reports `cut short at N minutes over M of K feed URLs`, and the
# unfinished chunk is not counted. scripts/budgeted_feed_run.py does the running and the counting;
# scripts/late_scanner_states.py records the state; the step's phase statement carries the sentence.
set -euo pipefail
RD="${1:?results dir}"
TARGET="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/pipeline_lib.sh" 2>/dev/null || true
mkdir -p "$RD/targeted" "$RD/logs" "$RD/feed" "$RD/meta/phases" "$RD/meta/cut"

# A feed that is empty is not a scanner that found nothing. Each stage below asks the
# shared guard before it runs, and prints its result anchored to the feed it read.
LATE_NOT_RUN=""

# Wall-clock budgets, in seconds, for the whole tool over the whole feed. They add up to 23 minutes
# against the step's 40-minute ceiling, which leaves room for the late Arjun pass and the statements
# after it. Overridable so a test can drive the truncation path in a second.
LATE_DAFOX_BUDGET_S="${LATE_DAFOX_BUDGET_S:-900}"
LATE_CORSY_BUDGET_S="${LATE_CORSY_BUDGET_S:-240}"
LATE_CRLFUZZ_BUDGET_S="${LATE_CRLFUZZ_BUDGET_S:-240}"
LATE_DAFOX_CHUNK="${LATE_DAFOX_CHUNK:-100}"
LATE_CORSY_CHUNK="${LATE_CORSY_CHUNK:-50}"
LATE_CRLFUZZ_CHUNK="${LATE_CRLFUZZ_CHUNK:-50}"

# The driver's own record for one tool, as shell variables. Sourcing it is how the numbers get out of
# the runner without a second parse in bash: a number re-derived in two places is two numbers.
read_budget_record() {
  # read_budget_record <kv file> -> BUDGET_STATE BUDGET_MS BUDGET_TOOL_EXIT BUDGET_MESSAGE
  BUDGET_STATE=complete; BUDGET_MS=0; BUDGET_TOOL_EXIT=0; BUDGET_MESSAGE=""
  local kv="$1"
  if [ -f "$kv" ]; then
    # shellcheck disable=SC1090
    . "$kv"
    BUDGET_STATE="${STATE:-complete}"
    BUDGET_MS="${ELAPSED_MS:-0}"
    BUDGET_TOOL_EXIT="${TOOL_EXIT:-0}"
    BUDGET_MESSAGE="${MESSAGE:-}"
    unset STATE ELAPSED_MS URLS_DONE URLS_TOTAL CHUNKS_DONE TOOL_EXIT MESSAGE
  fi
  return 0
}

# LATE_FED_SKIP_FEEDS lets a test drive this script with feeds it wrote itself; it is never set in a run.
if [ -z "${LATE_FED_SKIP_FEEDS:-}" ]; then
  python3 "$SCRIPT_DIR/build_scanner_feeds.py" --results-dir "$RD" --target "$TARGET" \
    2>>"$RD/logs/scanner_feeds.log" || true
fi

DALFOX_AUTH_ARGS=()
if [ -n "${AUTH_COOKIE:-}" ]; then
  DALFOX_AUTH_ARGS+=(-H "Cookie: ${AUTH_COOKIE}")
fi

# --- Dalfox (feed-driven, chunked, bounded)
# The output file is NOT truncated before the tool runs (2026-12-16). A file created empty up
# front is indistinguishable from a tool that ran and found nothing, and on run 49736963090
# dalfox died with a Go panic 28 minutes in and the stage was still recorded "empty - a real
# result over a non-empty input". The runner writes each chunk to its own file and merges only
# the chunks that finished, so the findings file holds exactly what was covered.
_df_rc=0
_df_tool_rc=0
_df_ms=0
_df_said=""
_df_cut=""
input_guard "$RD" late_scanners/dalfox "$RD/feed/dalfox_urls.txt" --output "$RD/targeted/dalfox_xss.txt" --unit "feed URLs" || _df_rc=$?
if ! command -v dalfox >/dev/null 2>&1; then
  echo "ℹ️ Dalfox skip — binary not installed"
elif [ "$_df_rc" -ne 0 ]; then
  echo "ℹ️ Dalfox skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN dalfox"
elif ! ua_required; then
  echo "ℹ️ Dalfox skip — the programme's User-Agent is not resolved in this step"
  LATE_NOT_RUN="$LATE_NOT_RUN dalfox"
else
  N=$(wc -l < "$RD/feed/dalfox_urls.txt" | tr -d ' ')
  echo "🦊 Dalfox on feed/dalfox_urls.txt ($N URLs) — chunked at ${LATE_DAFOX_CHUNK}, budget ${LATE_DAFOX_BUDGET_S}s"
  # --skip-headless (2026-12-17): run 49923903214's dalfox died with "panic: close of closed channel" in
  # chromedp's ExecAllocator, which is the headless browser dalfox uses for DOM XSS and inJS verification.
  # The flag exists in v2.8 and v2.9 ("Skipping headless browser base scanning[DOM XSS and inJS verify]").
  # The trade is real and it is recorded: a scanner that panics covers nothing, and DOM XSS is the price of
  # covering the rest until the browser path is stable on this runner.
  # --user-agent is passed here rather than through the dalfox() wrapper in pipeline_lib.sh, because the
  # runner execs the binary and a shell function does not cross that boundary. The policy check above is
  # the same one the wrapper makes.
  rm -f "$RD/targeted/dalfox_xss.txt"
  _df_driver_rc=0
  python3 "$SCRIPT_DIR/budgeted_feed_run.py" \
    --feed "$RD/feed/dalfox_urls.txt" --out "$RD/targeted/dalfox_xss.txt" --label dalfox \
    --budget-seconds "$LATE_DAFOX_BUDGET_S" --chunk-size "$LATE_DAFOX_CHUNK" \
    --log "$RD/logs/dalfox.log" --json-out "$RD/meta/cut/dalfox.json" \
    --kv-file "$RD/meta/cut/dalfox.env" --timeouts-tsv "$RD/logs/timeouts.tsv" \
    -- dalfox file "{chunk}" --silence --no-color --skip-bav --skip-headless \
    --user-agent "${SCAN_USER_AGENT}" "${DALFOX_AUTH_ARGS[@]}" -o "{out}" \
    >>"$RD/logs/dalfox.driver.log" 2>&1 || _df_driver_rc=$?
  read_budget_record "$RD/meta/cut/dalfox.env"
  _df_tool_rc="$BUDGET_TOOL_EXIT"
  _df_ms="$BUDGET_MS"
  if [ "$BUDGET_STATE" = "cut_short" ]; then _df_cut="$BUDGET_MESSAGE"; fi
  _df_said="$(head -c 2000 "$RD/logs/dalfox.log" 2>/dev/null || true)"
fi
if [ -n "$_df_cut" ]; then
  stage_result "$RD" late_scanners/dalfox --output "$RD/targeted/dalfox_xss.txt" \
    --tool-exit "$_df_tool_rc" --tool-said "$_df_said" --cut-short "$_df_cut"
else
  stage_result "$RD" late_scanners/dalfox --output "$RD/targeted/dalfox_xss.txt" \
    --tool-exit "$_df_tool_rc" --tool-said "$_df_said"
fi

# --- Corsy (API feed, chunked, bounded)
# Same rule as dalfox: no file created before the run, exit status kept, the tool's own output
# kept so a refusal can be read as a refusal (" - No valid URLs to test." is one).
_cy_rc=0
_cy_tool_rc=0
_cy_ms=0
_cy_said=""
_cy_cut=""
input_guard "$RD" late_scanners/corsy "$RD/feed/corsy_urls.txt" --output "$RD/targeted/corsy_findings.txt" --unit "feed URLs" || _cy_rc=$?
if [ ! -f "${CORSY_PY:-/tmp/Corsy/corsy.py}" ]; then
  echo "ℹ️ Corsy skip — ${CORSY_PY:-/tmp/Corsy/corsy.py} is not installed"
  # A tool that is not installed did not run: it is not_run, never empty (2026-12-17 - a missing corsy
  # read as "the target has no CORS misconfiguration" for as long as this branch said nothing).
  LATE_NOT_RUN="$LATE_NOT_RUN corsy"
elif [ "$_cy_rc" -ne 0 ]; then
  echo "ℹ️ Corsy skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN corsy"
else
  N=$(wc -l < "$RD/feed/corsy_urls.txt" | tr -d ' ')
  echo "🌐 Corsy on feed/corsy_urls.txt ($N) — API/priority only, chunked at ${LATE_CORSY_CHUNK}, budget ${LATE_CORSY_BUDGET_S}s"
  rm -f "$RD/targeted/corsy_findings.txt"
  _cy_driver_rc=0
  # The feed goes on stdin, not -i (2026-12-17). Corsy's own code is `if sys.stdin.isatty(): urls =
  # create_url_list(target, inp_file) else: urls = create_stdin_list(target, sys.stdin)`, and on a runner
  # stdin is a pipe, so -i was never read and corsy announced "- No valid URLs to test." over a 23-URL
  # feed. CORSY_PY is overridable so a test can point at a stub. Its JSON is flattened per chunk by
  # scripts/flatten_corsy.py, which used to be a python program inside a bash string in this file.
  python3 "$SCRIPT_DIR/budgeted_feed_run.py" \
    --feed "$RD/feed/corsy_urls.txt" --out "$RD/targeted/corsy_findings.txt" --label corsy \
    --budget-seconds "$LATE_CORSY_BUDGET_S" --chunk-size "$LATE_CORSY_CHUNK" --feed-on-stdin \
    --log "$RD/logs/corsy.stdout.log" --json-out "$RD/meta/cut/corsy.json" \
    --kv-file "$RD/meta/cut/corsy.env" --timeouts-tsv "$RD/logs/timeouts.tsv" \
    --transform "python3 $SCRIPT_DIR/flatten_corsy.py {out}" \
    -- python3 "${CORSY_PY:-/tmp/Corsy/corsy.py}" -o "{out}" \
    >>"$RD/logs/corsy.driver.log" 2>&1 || _cy_driver_rc=$?
  read_budget_record "$RD/meta/cut/corsy.env"
  _cy_tool_rc="$BUDGET_TOOL_EXIT"
  _cy_ms="$BUDGET_MS"
  if [ "$BUDGET_STATE" = "cut_short" ]; then _cy_cut="$BUDGET_MESSAGE"; fi
  _cy_said="$(head -c 2000 "$RD/logs/corsy.stdout.log" 2>/dev/null || true)"
fi
if [ -n "$_cy_cut" ]; then
  stage_result "$RD" late_scanners/corsy --output "$RD/targeted/corsy_findings.txt" \
    --tool-exit "$_cy_tool_rc" --tool-said "$_cy_said" --cut-short "$_cy_cut"
else
  stage_result "$RD" late_scanners/corsy --output "$RD/targeted/corsy_findings.txt" \
    --tool-exit "$_cy_tool_rc" --tool-said "$_cy_said"
fi

# --- CRLFuzz (feed-driven, chunked, bounded)
_cf_rc=0
_cf_tool_rc=0
_cf_ms=0
_cf_said=""
_cf_cut=""
input_guard "$RD" late_scanners/crlfuzz "$RD/feed/crlf_urls.txt" --output "$RD/targeted/crlfuzz_findings.txt" --unit "feed URLs" || _cf_rc=$?
if ! command -v crlfuzz >/dev/null 2>&1; then
  echo "ℹ️ CRLFuzz skip — binary not installed"
elif [ "$_cf_rc" -ne 0 ]; then
  echo "ℹ️ CRLFuzz skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN crlfuzz"
elif ! ua_required; then
  echo "ℹ️ CRLFuzz skip — the programme's User-Agent is not resolved in this step"
  LATE_NOT_RUN="$LATE_NOT_RUN crlfuzz"
else
  N=$(wc -l < "$RD/feed/crlf_urls.txt" | tr -d ' ')
  echo "✂️ CRLFuzz on feed/crlf_urls.txt ($N) — chunked at ${LATE_CRLFUZZ_CHUNK}, budget ${LATE_CRLFUZZ_BUDGET_S}s"
  rm -f "$RD/targeted/crlfuzz_findings.txt"
  _cf_driver_rc=0
  python3 "$SCRIPT_DIR/budgeted_feed_run.py" \
    --feed "$RD/feed/crlf_urls.txt" --out "$RD/targeted/crlfuzz_findings.txt" --label crlfuzz \
    --budget-seconds "$LATE_CRLFUZZ_BUDGET_S" --chunk-size "$LATE_CRLFUZZ_CHUNK" \
    --log "$RD/logs/crlfuzz.log" --json-out "$RD/meta/cut/crlfuzz.json" \
    --kv-file "$RD/meta/cut/crlfuzz.env" --timeouts-tsv "$RD/logs/timeouts.tsv" \
    -- crlfuzz -l "{chunk}" -o "{out}" -H "User-Agent: ${SCAN_USER_AGENT}" \
    >>"$RD/logs/crlfuzz.driver.log" 2>&1 || _cf_driver_rc=$?
  read_budget_record "$RD/meta/cut/crlfuzz.env"
  _cf_tool_rc="$BUDGET_TOOL_EXIT"
  _cf_ms="$BUDGET_MS"
  if [ "$BUDGET_STATE" = "cut_short" ]; then _cf_cut="$BUDGET_MESSAGE"; fi
  _cf_said="$(head -c 2000 "$RD/logs/crlfuzz.log" 2>/dev/null || true)"
fi
if [ -n "$_cf_cut" ]; then
  stage_result "$RD" late_scanners/crlfuzz --output "$RD/targeted/crlfuzz_findings.txt" \
    --tool-exit "$_cf_tool_rc" --tool-said "$_cf_said" --cut-short "$_cf_cut"
else
  stage_result "$RD" late_scanners/crlfuzz --output "$RD/targeted/crlfuzz_findings.txt" \
    --tool-exit "$_cf_tool_rc" --tool-said "$_cf_said"
fi

# Optional second Arjun pass on API endpoints only
if command -v arjun >/dev/null 2>&1 && [ -s "$RD/feed/arjun_endpoints.txt" ]; then
  echo "🔍 Arjun second pass on feed/arjun_endpoints.txt (API)"
  : > /tmp/arjun_late.txt
  while IFS= read -r host; do
    [ -z "$host" ] && continue
    : > /tmp/arjun_one.txt
    arjun -u "$host" -t 8 --rate-limit 15 -oT /tmp/arjun_one.txt 2>>"$RD/logs/arjun_late.log" || true
    [ -s /tmp/arjun_one.txt ] && sed "s#^#[$host] #" /tmp/arjun_one.txt >> /tmp/arjun_late.txt
  done < "$RD/feed/arjun_endpoints.txt"
  if [ -s /tmp/arjun_late.txt ]; then
    cat /tmp/arjun_late.txt >> "$RD/targeted/arjun_params.txt"
    sort -u "$RD/targeted/arjun_params.txt" -o "$RD/targeted/arjun_params.txt" || true
  fi
  echo "✅ Arjun late merge done"
else
  echo "ℹ️ Arjun late skip — no API feed or binary"
fi

LATE_NOT_RUN="$LATE_NOT_RUN" DF_RC="$_df_tool_rc" CY_RC="$_cy_tool_rc" CF_RC="$_cf_tool_rc" \
DF_MS="${_df_ms:-0}" CY_MS="${_cy_ms:-0}" CF_MS="${_cf_ms:-0}" \
DF_SAID="$(printf '%s' "${_df_said:-}" | head -c 2000)" CY_SAID="$(printf '%s' "${_cy_said:-}" | head -c 2000)" \
CF_SAID="$(printf '%s' "${_cf_said:-}" | head -c 2000)" \
  python3 "$SCRIPT_DIR/late_scanner_states.py" --results-dir "$RD"

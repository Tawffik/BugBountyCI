#!/usr/bin/env bash
# Late scanners: run ONLY on feed/* built after PI/API/JS/Arjun.
# Stop conditions = empty feed or tool finished list (not arbitrary mid-list kill).
set -euo pipefail
RD="${1:?results dir}"
TARGET="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/pipeline_lib.sh" 2>/dev/null || true
mkdir -p "$RD/targeted" "$RD/logs" "$RD/feed" "$RD/meta/phases"

# A feed that is empty is not a scanner that found nothing. Each stage below asks the
# shared guard before it runs, and prints its result anchored to the feed it read.
LATE_NOT_RUN=""

# LATE_FED_SKIP_FEEDS lets a test drive this script with feeds it wrote itself; it is never set in a run.
if [ -z "${LATE_FED_SKIP_FEEDS:-}" ]; then
  python3 "$SCRIPT_DIR/build_scanner_feeds.py" --results-dir "$RD" --target "$TARGET" \
    2>>"$RD/logs/scanner_feeds.log" || true
fi

DALFOX_AUTH_ARGS=()
if [ -n "${AUTH_COOKIE:-}" ]; then
  DALFOX_AUTH_ARGS+=(-H "Cookie: ${AUTH_COOKIE}")
fi

# --- Dalfox (feed-driven)
# The output file is NOT truncated before the tool runs (2026-12-16). A file created empty up
# front is indistinguishable from a tool that ran and found nothing, and on run 49736963090
# dalfox died with a Go panic 28 minutes in and the stage was still recorded "empty - a real
# result over a non-empty input". The tool writes to a fresh .new path, its exit status is kept,
# and the file only becomes the result when the tool exits.
_df_rc=0
_df_tool_rc=0
_df_said=""
input_guard "$RD" late_scanners/dalfox "$RD/feed/dalfox_urls.txt" --output "$RD/targeted/dalfox_xss.txt" --unit "feed URLs" || _df_rc=$?
if ! command -v dalfox >/dev/null 2>&1; then
  echo "ℹ️ Dalfox skip — binary not installed"
elif [ "$_df_rc" -ne 0 ]; then
  echo "ℹ️ Dalfox skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN dalfox"
else
  N=$(wc -l < "$RD/feed/dalfox_urls.txt" | tr -d ' ')
  echo "🦊 Dalfox on feed/dalfox_urls.txt ($N URLs) — cycle = list complete"
  rm -f "$RD/.tmp/dalfox.new"
  _df_t0=$(date +%s%N)
  # --skip-headless (2026-12-17): run 49923903214's dalfox died with "panic: close of closed channel" in
  # chromedp's ExecAllocator, which is the headless browser dalfox uses for DOM XSS and inJS verification.
  # The flag exists in v2.8 and v2.9 ("Skipping headless browser base scanning[DOM XSS and inJS verify]").
  # The trade is real and it is recorded: a scanner that panics covers nothing, and DOM XSS is the price of
  # covering the rest until the browser path is stable on this runner.
  dalfox file "$RD/feed/dalfox_urls.txt" --silence --no-color --skip-bav --skip-headless \
    "${DALFOX_AUTH_ARGS[@]}" -o "$RD/.tmp/dalfox.new" \
    >>"$RD/logs/dalfox.stdout.log" 2>>"$RD/logs/dalfox.log" || _df_tool_rc=$?
  _df_ms=$(( ($(date +%s%N) - _df_t0) / 1000000 ))
  if [ -s "$RD/.tmp/dalfox.new" ]; then mv "$RD/.tmp/dalfox.new" "$RD/targeted/dalfox_xss.txt"; fi
  _df_said="$(cat "$RD/logs/dalfox.stdout.log" "$RD/logs/dalfox.log" 2>/dev/null || true)"
fi
stage_result "$RD" late_scanners/dalfox --output "$RD/targeted/dalfox_xss.txt" \
  --tool-exit "$_df_tool_rc" --tool-said "$_df_said"

# --- Corsy (API feed)
# Same rule as dalfox: no file created before the run, exit status kept, the tool's own output
# kept so a refusal can be read as a refusal (" - No valid URLs to test." is one).
_cy_rc=0
_cy_tool_rc=0
_cy_said=""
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
  echo "🌐 Corsy on feed/corsy_urls.txt ($N) — API/priority only"
  rm -f /tmp/corsy_out.json
  _cy_t0=$(date +%s%N)
  # The feed goes on stdin, not -i (2026-12-17). Corsy's own code is `if sys.stdin.isatty(): urls =
  # create_url_list(target, inp_file) else: urls = create_stdin_list(target, sys.stdin)`, and on a runner
  # stdin is a pipe, so -i was never read and corsy announced "- No valid URLs to test." over a 23-URL
  # feed. CORSY_PY is overridable so a test can point at a stub.
  python3 "${CORSY_PY:-/tmp/Corsy/corsy.py}" -o /tmp/corsy_out.json < "$RD/feed/corsy_urls.txt" \
    >>"$RD/logs/corsy.stdout.log" 2>>"$RD/logs/corsy.log" || _cy_tool_rc=$?
  _cy_ms=$(( ($(date +%s%N) - _cy_t0) / 1000000 ))
  _cy_said="$(cat "$RD/logs/corsy.stdout.log" "$RD/logs/corsy.log" 2>/dev/null || true)"
  if [ -f /tmp/corsy_out.json ]; then
    python3 -c '
import json,sys
src,dst="/tmp/corsy_out.json",sys.argv[1]
try:
    data=json.load(open(src,encoding="utf-8"))
except Exception:
    open(dst,"w",encoding="utf-8").write("")
    raise SystemExit(0)
lines=[]
if isinstance(data, dict):
    for host, findings in data.items():
        lines.append("%s: %s" % (host, findings))
elif isinstance(data, list):
    lines=[json.dumps(x) for x in data]
else:
    lines=[str(data)]
open(dst,"w",encoding="utf-8").write("\n".join(lines)+("\n" if lines else ""))
' "$RD/targeted/corsy_findings.txt" 2>>"$RD/logs/corsy.log" || \
      cp /tmp/corsy_out.json "$RD/targeted/corsy_findings.txt" 2>/dev/null || true
  fi
fi
stage_result "$RD" late_scanners/corsy --output "$RD/targeted/corsy_findings.txt" \
  --tool-exit "$_cy_tool_rc" --tool-said "$_cy_said"

# --- CRLFuzz (feed-driven)
_cf_rc=0
_cf_tool_rc=0
_cf_said=""
input_guard "$RD" late_scanners/crlfuzz "$RD/feed/crlf_urls.txt" --output "$RD/targeted/crlfuzz_findings.txt" --unit "feed URLs" || _cf_rc=$?
if ! command -v crlfuzz >/dev/null 2>&1; then
  echo "ℹ️ CRLFuzz skip — binary not installed"
elif [ "$_cf_rc" -ne 0 ]; then
  echo "ℹ️ CRLFuzz skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN crlfuzz"
else
  N=$(wc -l < "$RD/feed/crlf_urls.txt" | tr -d ' ')
  echo "✂️ CRLFuzz on feed/crlf_urls.txt ($N)"
  rm -f "$RD/.tmp/crlfuzz.new"
  _cf_t0=$(date +%s%N)
  crlfuzz -l "$RD/feed/crlf_urls.txt" -o "$RD/.tmp/crlfuzz.new" \
    >>"$RD/logs/crlfuzz.stdout.log" 2>>"$RD/logs/crlfuzz.log" || _cf_tool_rc=$?
  _cf_ms=$(( ($(date +%s%N) - _cf_t0) / 1000000 ))
  if [ -s "$RD/.tmp/crlfuzz.new" ]; then mv "$RD/.tmp/crlfuzz.new" "$RD/targeted/crlfuzz_findings.txt"; fi
  _cf_said="$(cat "$RD/logs/crlfuzz.stdout.log" "$RD/logs/crlfuzz.log" 2>/dev/null || true)"
fi
stage_result "$RD" late_scanners/crlfuzz --output "$RD/targeted/crlfuzz_findings.txt" \
  --tool-exit "$_cf_tool_rc" --tool-said "$_cf_said"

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

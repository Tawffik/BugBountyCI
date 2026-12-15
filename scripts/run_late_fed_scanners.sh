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

python3 "$SCRIPT_DIR/build_scanner_feeds.py" --results-dir "$RD" --target "$TARGET" \
  2>>"$RD/logs/scanner_feeds.log" || true

DALFOX_AUTH_ARGS=()
if [ -n "${AUTH_COOKIE:-}" ]; then
  DALFOX_AUTH_ARGS+=(-H "Cookie: ${AUTH_COOKIE}")
fi

# --- Dalfox (feed-driven)
: > "$RD/targeted/dalfox_xss.txt"
_df_rc=0
input_guard "$RD" late_scanners/dalfox "$RD/feed/dalfox_urls.txt" --output "$RD/targeted/dalfox_xss.txt" --unit "feed URLs" || _df_rc=$?
if ! command -v dalfox >/dev/null 2>&1; then
  echo "ℹ️ Dalfox skip — binary not installed"
elif [ "$_df_rc" -ne 0 ]; then
  echo "ℹ️ Dalfox skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN dalfox"
else
  N=$(wc -l < "$RD/feed/dalfox_urls.txt" | tr -d ' ')
  echo "🦊 Dalfox on feed/dalfox_urls.txt ($N URLs) — cycle = list complete"
  dalfox file "$RD/feed/dalfox_urls.txt" --silence --no-color --skip-bav \
    "${DALFOX_AUTH_ARGS[@]}" -o "$RD/targeted/dalfox_xss.txt" \
    2>>"$RD/logs/dalfox.log" || true
fi
stage_result "$RD" late_scanners/dalfox

# --- Corsy (API feed)
: > "$RD/targeted/corsy_findings.txt"
_cy_rc=0
input_guard "$RD" late_scanners/corsy "$RD/feed/corsy_urls.txt" --output "$RD/targeted/corsy_findings.txt" --unit "feed URLs" || _cy_rc=$?
if [ ! -f /tmp/Corsy/corsy.py ]; then
  echo "ℹ️ Corsy skip — /tmp/Corsy not installed"
elif [ "$_cy_rc" -ne 0 ]; then
  echo "ℹ️ Corsy skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN corsy"
else
  N=$(wc -l < "$RD/feed/corsy_urls.txt" | tr -d ' ')
  echo "🌐 Corsy on feed/corsy_urls.txt ($N) — API/priority only"
  python3 /tmp/Corsy/corsy.py -i "$RD/feed/corsy_urls.txt" -o /tmp/corsy_out.json \
    2>>"$RD/logs/corsy.log" || true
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
stage_result "$RD" late_scanners/corsy

# --- CRLFuzz (feed-driven)
: > "$RD/targeted/crlfuzz_findings.txt"
_cf_rc=0
input_guard "$RD" late_scanners/crlfuzz "$RD/feed/crlf_urls.txt" --output "$RD/targeted/crlfuzz_findings.txt" --unit "feed URLs" || _cf_rc=$?
if ! command -v crlfuzz >/dev/null 2>&1; then
  echo "ℹ️ CRLFuzz skip — binary not installed"
elif [ "$_cf_rc" -ne 0 ]; then
  echo "ℹ️ CRLFuzz skip — the guard refused its feed (see the not_run line above)"
  LATE_NOT_RUN="$LATE_NOT_RUN crlfuzz"
else
  N=$(wc -l < "$RD/feed/crlf_urls.txt" | tr -d ' ')
  echo "✂️ CRLFuzz on feed/crlf_urls.txt ($N)"
  crlfuzz -l "$RD/feed/crlf_urls.txt" -o "$RD/targeted/crlfuzz_findings.txt" \
    2>>"$RD/logs/crlfuzz.log" || true
fi
stage_result "$RD" late_scanners/crlfuzz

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

LATE_NOT_RUN="$LATE_NOT_RUN" python3 -c "
import json, os, time
from pathlib import Path
rd = Path(r'''$RD''')
not_run = os.environ.get('LATE_NOT_RUN', '').split()
def nlines(path, tool):
    if tool in not_run:
        return None
    p = rd / path
    if not p.is_file():
        return None
    return sum(1 for x in p.read_text(encoding='utf-8', errors='replace').splitlines() if x.strip())
summary = {
  'phase': 'late_fed_scanners',
  # A stage whose feed was empty did not run; its count is null, not 0.
  'status': 'not_run' if not_run else 'ok',
  'detail': {
    'dalfox': nlines('targeted/dalfox_xss.txt', 'dalfox'),
    'corsy': nlines('targeted/corsy_findings.txt', 'corsy'),
    'crlfuzz': nlines('targeted/crlfuzz_findings.txt', 'crlfuzz'),
    'arjun_params': nlines('targeted/arjun_params.txt', 'arjun'),
    'not_run': not_run,
  },
  'ts': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
}
(rd / 'meta' / 'phases').mkdir(parents=True, exist_ok=True)
(rd / 'meta' / 'phases' / 'late_fed_scanners.json').write_text(json.dumps(summary) + '\n', encoding='utf-8')
print(json.dumps(summary))
"

#!/usr/bin/env bash
# Late scanners: run ONLY on feed/* built after PI/API/JS/Arjun.
# Stop conditions = empty feed or tool finished list (not arbitrary mid-list kill).
set -euo pipefail
RD="${1:?results dir}"
TARGET="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$RD/targeted" "$RD/logs" "$RD/feed" "$RD/meta/phases"

python3 "$SCRIPT_DIR/build_scanner_feeds.py" --results-dir "$RD" --target "$TARGET" \
  2>>"$RD/logs/scanner_feeds.log" || true

DALFOX_AUTH_ARGS=()
if [ -n "${AUTH_COOKIE:-}" ]; then
  DALFOX_AUTH_ARGS+=(-H "Cookie: ${AUTH_COOKIE}")
fi

# --- Dalfox (feed-driven)
: > "$RD/targeted/dalfox_xss.txt"
if command -v dalfox >/dev/null 2>&1 && [ -s "$RD/feed/dalfox_urls.txt" ]; then
  N=$(wc -l < "$RD/feed/dalfox_urls.txt" | tr -d ' ')
  echo "🦊 Dalfox on feed/dalfox_urls.txt ($N URLs) — cycle = list complete"
  dalfox file "$RD/feed/dalfox_urls.txt" --silence --no-color --skip-bav \
    "${DALFOX_AUTH_ARGS[@]}" -o "$RD/targeted/dalfox_xss.txt" \
    2>>"$RD/logs/dalfox.log" || true
else
  echo "ℹ️ Dalfox skip — no feed/dalfox_urls.txt or binary missing"
fi
echo "✅ Dalfox lines: $(wc -l < "$RD/targeted/dalfox_xss.txt" 2>/dev/null || echo 0)"

# --- Corsy (API feed)
: > "$RD/targeted/corsy_findings.txt"
if [ -f /tmp/Corsy/corsy.py ] && [ -s "$RD/feed/corsy_urls.txt" ]; then
  N=$(wc -l < "$RD/feed/corsy_urls.txt" | tr -d ' ')
  echo "🌐 Corsy on feed/corsy_urls.txt ($N) — API/priority only"
  python3 /tmp/Corsy/corsy.py -i "$RD/feed/corsy_urls.txt" -o /tmp/corsy_out.json \
    2>>"$RD/logs/corsy.log" || true
  if [ -f /tmp/corsy_out.json ]; then
    python3 - <<'PY' /tmp/corsy_out.json "$RD/targeted/corsy_findings.txt" 2>/dev/null || \
      cp /tmp/corsy_out.json "$RD/targeted/corsy_findings.txt" 2>/dev/null || true
import json,sys
src,dst=sys.argv[1],sys.argv[2]
try:
  data=json.load(open(src))
except Exception:
  open(dst,"w").write("")
  raise SystemExit
lines=[]
if isinstance(data, dict):
  for host, findings in data.items():
    lines.append(f"{host}: {findings}")
elif isinstance(data, list):
  lines=[json.dumps(x) for x in data]
open(dst,"w").write("\n".join(lines)+("\n" if lines else ""))
PY
  fi
else
  echo "ℹ️ Corsy skip — no API feed or Corsy missing"
fi
echo "✅ Corsy lines: $(wc -l < "$RD/targeted/corsy_findings.txt" 2>/dev/null || echo 0)"

# --- CRLFuzz (feed-driven)
: > "$RD/targeted/crlfuzz_findings.txt"
if command -v crlfuzz >/dev/null 2>&1 && [ -s "$RD/feed/crlf_urls.txt" ]; then
  N=$(wc -l < "$RD/feed/crlf_urls.txt" | tr -d ' ')
  echo "✂️ CRLFuzz on feed/crlf_urls.txt ($N)"
  crlfuzz -l "$RD/feed/crlf_urls.txt" -o "$RD/targeted/crlfuzz_findings.txt" \
    2>>"$RD/logs/crlfuzz.log" || true
else
  echo "ℹ️ CRLFuzz skip — no feed/crlf_urls.txt or binary missing"
fi
echo "✅ CRLFuzz lines: $(wc -l < "$RD/targeted/crlfuzz_findings.txt" 2>/dev/null || echo 0)"

# Optional second Arjun pass on API endpoints only (after PI) — short list
if command -v arjun >/dev/null 2>&1 && [ -s "$RD/feed/arjun_endpoints.txt" ]; then
  echo "🔍 Arjun second pass on feed/arjun_endpoints.txt (API)"
  : > /tmp/arjun_late.txt
  while IFS= read -r host; do
    [ -z "$host" ] && continue
    arjun -u "$host" -t 8 --rate-limit 15 -oT /tmp/arjun_one.txt 2>>"$RD/logs/arjun_late.log" || true
    [ -s /tmp/arjun_one.txt ] && cat /tmp/arjun_one.txt >> /tmp/arjun_late.txt
  done < "$RD/feed/arjun_endpoints.txt"
  if [ -s /tmp/arjun_late.txt ]; then
    cat /tmp/arjun_late.txt >> "$RD/targeted/arjun_params.txt"
    sort -u "$RD/targeted/arjun_params.txt" -o "$RD/targeted/arjun_params.txt" || true
  fi
  echo "✅ Arjun late merge done"
fi

python3 - <<PY
import json, time
from pathlib import Path
rd = Path("$RD")
summary = {
  "phase": "late_fed_scanners",
  "status": "ok",
  "detail": {
    "dalfox": sum(1 for _ in open(rd/"targeted"/"dalfox_xss.txt")) if (rd/"targeted"/"dalfox_xss.txt").is_file() else 0,
    "corsy": sum(1 for _ in open(rd/"targeted"/"corsy_findings.txt")) if (rd/"targeted"/"corsy_findings.txt").is_file() else 0,
    "crlfuzz": sum(1 for _ in open(rd/"targeted"/"crlfuzz_findings.txt")) if (rd/"targeted"/"crlfuzz_findings.txt").is_file() else 0,
  },
  "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
(rd/"meta"/"phases").mkdir(parents=True, exist_ok=True)
(rd/"meta"/"phases"/"late_fed_scanners.json").write_text(json.dumps(summary)+"\n")
print(json.dumps(summary))
PY

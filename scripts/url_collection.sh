#!/usr/bin/env bash
set -eo pipefail
_LIB="$(cd "$(dirname "$0")" && pwd)/pipeline_lib.sh"
[ -f "$_LIB" ] && . "$_LIB"
# Passive URL sources (wayback/gau/CDX) must NEVER go through Tor:
# archive.org and similar block Tor exits → empty wayback + wasted time.
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy 2>/dev/null || true

RD="results/$TIMESTAMP"

# --- Adaptive timeout scaling for large targets (2026-09-14) ---
# Every timeout below was tuned against small/medium targets (~10-100
# subdomains). Confirmed on a real run against binance.com (12,810 confirmed
# subdomains, 23,251 live hosts): wayback/gau/katana/hakrawler/gospider all
# hit their fixed ceiling before covering a meaningful fraction of the
# surface (gau explicitly logged "killed by timeout"), leaving only 533
# total URLs - a collection failure, not evidence the target has few URLs.
# Double the per-tool timeouts once the live surface crosses 1000 hosts so
# large targets get a proportionally longer collection window. The
# corresponding step's timeout-minutes was raised (30 -> 50) to give this
# room without hitting the job-level step timeout instead.
LIVE_COUNT=$(wc -l < "$RD/live/live.txt" 2>/dev/null || echo 0)
TIMEOUT_SCALE=1
[ "${LIVE_COUNT:-0}" -gt 200 ] 2>/dev/null && TIMEOUT_SCALE=2
[ "${LIVE_COUNT:-0}" -gt 1000 ] 2>/dev/null && TIMEOUT_SCALE=3
scale_timeout() { echo $(( $1 * TIMEOUT_SCALE )); }
echo "ℹ️ URL Collection timeout scale: x${TIMEOUT_SCALE} (live hosts=${LIVE_COUNT:-0})"

INPUT="$RD/subdomains/all_subs.txt"
[ -s "$INPUT" ] || { echo "$TARGET" > /tmp/fallback.txt; INPUT=/tmp/fallback.txt; }
AUTH_ARGS=()
[ -n "$AUTH_COOKIE" ] && AUTH_ARGS+=(-H "Cookie: $AUTH_COOKIE")
[ -n "$AUTH_HEADER" ] && AUTH_ARGS+=(-H "$AUTH_HEADER")
echo "🔍 Wayback..."
# BUGFIX: this used to feed waybackurls the narrow discovered-subdomains
# list instead of the target's root domain. waybackurls queries the
# Wayback CDX API with matchType=domain, which ALREADY expands to every
# subdomain archive.org has ever seen for whatever host you give it - so
# feeding it 14 individually-discovered (often internal/test-looking,
# e.g. "api-website-internal.capital.com") subdomains one by one is
# both redundant with, and strictly narrower than, just querying the
# root domain once. Confirmed on a real run: archive.org has no history
# for obscure internal subdomains like that (0 results, expected), which
# this fix stops relying on entirely.
#
# BUGFIX 2: 150s was too short. Confirmed on a real run against a large,
# 26-year-old domain (superdrug.com, live since 2000): a direct,
# LIMITED (limit=5) diagnostic query to the exact same CDX API returned
# real data instantly, proving the API itself is reachable and has
# plenty of history - but waybackurls asks for the ENTIRE unlimited
# history in one request, which for a domain this old/large can
# legitimately take longer than 150s to fully download, so our own
# timeout was killing it before it ever got a response to write out
# (0 bytes in both the output file AND the log - a killed process gets
# no chance to log anything). 300s gives large/old domains a fair shot;
# the explicit exit-code check makes it obvious next time if 300s still
# isn't enough (124 = timeout killed it) versus a genuine clean-but-
# empty completion.
# GHA runs bash -e: timeout exit 124 would abort the whole step.
timeout $(scale_timeout 480) bash -c 'echo "$TARGET" | waybackurls' > "$RD/urls/wayback.txt" 2>>"$RD/logs/wayback.log" || wb_exit=$?
wb_exit=${wb_exit:-0}
if [ "$wb_exit" -eq 124 ]; then
  echo "⚠️ waybackurls killed by 480s timeout (partial/empty possible)" | tee -a "$RD/logs/wayback.log"
fi
# Diagnostic: confirmed via httpx that this runner's outbound network is
# fine in general, but public archive APIs (unlike the target) are a
# DIFFERENT, third-party dependency with their own independent rate-
# limiting - GitHub Actions' shared runner IP ranges are commonly
# throttled by exactly these services due to abuse from unrelated
# workflows. If wayback.txt/gau.txt come up empty again, this captures
# the CDX API's raw response so the next run can tell "genuinely no
# archived history" apart from "this runner's IP got rate-limited".
if [ ! -s "$RD/urls/wayback.txt" ]; then
  echo "ℹ️ waybackurls returned empty - multi-strategy CDX fallback..."
  # Diag (may return 503 when archive.org is overloaded - capital.com run)
  cdx_code=$(curl -sL --max-time 20 -o "$RD/meta/archive_cdx_diag.txt" -w "%{http_code}" \
    "https://web.archive.org/cdx/search/cdx?url=$TARGET/*&output=json&limit=5&filter=statuscode:200" 2>>"$RD/logs/wayback.log" || echo "000")
  echo "HTTP_STATUS:${cdx_code}" | tee -a "$RD/meta/archive_cdx_diag.txt"
  # Strategy A: text fl=original (retry once on 503)
  for attempt in 1 2; do
    curl -sL --max-time 180 \
      "https://web.archive.org/cdx/search/cdx?url=$TARGET/*&output=text&fl=original&collapse=urlkey&limit=25000" \
      2>>"$RD/logs/wayback.log" | grep -Eo 'https?://[^[:space:]"]+' | sort -u > "$RD/urls/wayback.txt" || true
    [ -s "$RD/urls/wayback.txt" ] && break
    echo "ℹ️ CDX attempt $attempt empty - sleep 5s and retry..."
    sleep 5
  done
  # Strategy B: JSON parse
  if [ ! -s "$RD/urls/wayback.txt" ]; then
    echo "ℹ️ CDX text empty - trying JSON CDX parse..."
    curl -sL --max-time 180 -o /tmp/cdx.json \
      "https://web.archive.org/cdx/search/cdx?url=$TARGET/*&output=json&fl=original&collapse=urlkey&limit=25000" \
      2>>"$RD/logs/wayback.log" || true
    if [ -s /tmp/cdx.json ]; then
      jq -r '.[1:][]? | if type=="array" then .[0] else . end' /tmp/cdx.json 2>/dev/null \
        | grep -Eo 'https?://[^[:space:]"]+' | sort -u > "$RD/urls/wayback.txt" || true
    fi
  fi
  # Strategy C: apex + www separately
  if [ ! -s "$RD/urls/wayback.txt" ]; then
    for host in "$TARGET" "www.$TARGET"; do
      curl -sL --max-time 45 \
        "https://web.archive.org/cdx/search/cdx?url=${host}/*&output=text&fl=original&collapse=urlkey&limit=8000" \
        2>>"$RD/logs/wayback.log" | grep -Eo 'https?://[^[:space:]"]+' >> "$RD/urls/wayback.txt" || true
    done
    sort -u -o "$RD/urls/wayback.txt" "$RD/urls/wayback.txt" 2>/dev/null || true
  fi
  # Strategy D: AlienVault OTX passive URL list (independent of archive.org)
  if [ ! -s "$RD/urls/wayback.txt" ] || [ "$(wc -l < "$RD/urls/wayback.txt")" -lt 20 ]; then
    echo "ℹ️ Fetching AlienVault OTX URL list for $TARGET..."
    curl -sL --max-time 30 \
      "https://otx.alienvault.com/api/v1/indicators/domain/$TARGET/url_list?limit=200" \
      2>>"$RD/logs/wayback.log" | jq -r '.url_list[]?.url // empty' 2>/dev/null \
      | grep -Eo 'https?://[^[:space:]"]+' >> "$RD/urls/wayback.txt" || true
    sort -u -o "$RD/urls/wayback.txt" "$RD/urls/wayback.txt" 2>/dev/null || true
  fi
  if [ -s "$RD/urls/wayback.txt" ]; then
    echo "✅ CDX/OTX fallback recovered $(wc -l < "$RD/urls/wayback.txt") URLs"
  else
    echo "ℹ️ CDX/OTX fallback empty - see meta/archive_cdx_diag.txt"
  fi
fi
touch "$RD/urls/wayback.txt" "$RD/urls/wayback_js.txt" "$RD/urls/gau.txt" "$RD/urls/waymore.txt" "$RD/urls/katana.txt" "$RD/urls/hakrawler.txt" "$RD/urls/gospider.txt" "$RD/urls/urlscan.txt" "$RD/urls/otx.txt" "$RD/urls/html_extract.txt" "$RD/urls/robots_sitemap.txt" "$RD/urls/juicy.txt"
echo "🔍 Gau..."
# Non-IP fixes: default config (missing ~/.gau.toml caused noisy warnings),
# longer timeouts (45s retry was too short — confirmed timeout kills on real runs),
# and explicit source status for operator honesty (empty ≠ target clean).
mkdir -p "$HOME"
if [ ! -f "$HOME/.gau.toml" ]; then
  cat > "$HOME/.gau.toml" << 'GAUCFG'
# Generated by BugBountyCI url_collection — no secrets required for these providers.
[default]
providers = ["wayback", "commoncrawl", "otx", "urlscan"]
verbose = false
threads = 3
GAUCFG
  echo "ℹ️ wrote $HOME/.gau.toml (default providers)" | tee -a "$RD/logs/gau.log"
fi
# bash -e: must absorb timeout 124 or step dies before katana/urlscan/merge
# The exit code is kept, not thrown away. On run 49539146847 gau ran twice, exited 0
# and wrote an empty file, and nothing in the run could say whether that was the target
# (no archive holds it), the tool, or the runner. exit 127 is gau not being installed at
# all - a stage that never existed, which is not a zero. exit 124 is a kill at the cap.
GAU_T1=$(scale_timeout 480)
GAU_T2=$(scale_timeout 240)
gau_exit1=""
gau_exit2=""
if ! command -v gau >/dev/null 2>&1; then
  : > "$RD/urls/gau.txt"
  echo "⚠️ gau is not installed in this run - its row says not_configured (gau), not zero" | tee -a "$RD/logs/gau.log"
else
  timeout "$GAU_T1" gau "$TARGET" --subs --providers wayback,commoncrawl,otx,urlscan --o "$RD/urls/gau.txt" 2>>"$RD/logs/gau.log" || gau_exit1=$?
  gau_exit1=${gau_exit1:-0}
  if [ "$gau_exit1" -eq 124 ]; then
    echo "⚠️ gau killed by timeout (${GAU_T1}s) - continuing with other URL sources" | tee -a "$RD/logs/gau.log"
  fi
  if [ ! -s "$RD/urls/gau.txt" ]; then
    echo "ℹ️ gau --subs empty - retrying without --subs (${GAU_T2}s)..." | tee -a "$RD/logs/gau.log"
    timeout "$GAU_T2" gau "$TARGET" --providers wayback,commoncrawl,otx,urlscan --o "$RD/urls/gau.txt" 2>>"$RD/logs/gau.log" || gau_exit2=$?
    gau_exit2=${gau_exit2:-0}
    if [ "$gau_exit2" -eq 124 ]; then
      echo "⚠️ gau retry killed by timeout" | tee -a "$RD/logs/gau.log"
    fi
  fi
fi
mkdir -p "$RD/meta"
printf '{"tool":"gau","exit1":"%s","exit2":"%s","count":%s}\n' \
  "${gau_exit1:-}" "${gau_exit2:-}" "$(wc -l < "$RD/urls/gau.txt" 2>/dev/null || echo 0)" \
  > "$RD/meta/gau_run.json" 2>/dev/null || true
echo "ℹ️ gau: $(wc -l < "$RD/urls/gau.txt" 2>/dev/null || echo 0) URL(s) (exit1=${gau_exit1:-n/a} exit2=${gau_exit2:-n/a}) - if that is 0, the provider probe says which kind of zero it is"
echo "🔍 Waymore (passive URL harvest — complements wayback/gau)..."
touch "$RD/urls/waymore.txt"
# Non-IP: if Actions secrets expose API keys as env, seed waymore config (no IP change).
if [ -n "${URLSCAN_API_KEY:-}${VIRUSTOTAL_API_KEY:-}${VT_API_KEY:-}" ]; then
  mkdir -p "$HOME/.config/waymore" 2>/dev/null || mkdir -p "$HOME" 
  WM_CFG="$HOME/.config/waymore/config.yml"
  [ -f "$WM_CFG" ] || WM_CFG="$HOME/config.yml"
  {
    echo "# generated by BugBountyCI — optional keys from env"
    [ -n "${URLSCAN_API_KEY:-}" ] && echo "URLSCAN_API_KEY: ${URLSCAN_API_KEY}"
    [ -n "${VIRUSTOTAL_API_KEY:-}" ] && echo "VIRUSTOTAL_API_KEY: ${VIRUSTOTAL_API_KEY}"
    [ -n "${VT_API_KEY:-}" ] && [ -z "${VIRUSTOTAL_API_KEY:-}" ] && echo "VIRUSTOTAL_API_KEY: ${VT_API_KEY}"
  } > "$HOME/config.yml"
  # waymore looks for config.yml in cwd / home depending on version
  cp -f "$HOME/config.yml" /tmp/waymore_config.yml 2>/dev/null || true
  echo "ℹ️ waymore API key env present — wrote config.yml for waymore" | tee -a "$RD/logs/waymore.log"
else
  echo "ℹ️ waymore: no URLSCAN_API_KEY/VIRUSTOTAL_API_KEY in env (optional; improves passive yield)" | tee -a "$RD/logs/waymore.log"
fi
if command -v waymore >/dev/null 2>&1; then
  mkdir -p /tmp/waymore_out
  # BUGFIX (2026-09-16): do not use ambiguous -o (must be -oU).
  # Keys are OPTIONAL — waymore routinely yields hundreds of thousands without
  # URLSCAN/VT (#175). #176 zero yield was provider/network flakiness
  # (CommonCrawl ERR in log), not "requires keys". Always retry once if empty.
  WM_T1=$(scale_timeout 360)
  WM_T2=$(scale_timeout 420)
  echo "ℹ️ waymore attempt 1 (timeout=${WM_T1}s, no keys required)..." | tee -a "$RD/logs/waymore.log"
  set +e
  timeout "$WM_T1" waymore -i "$TARGET" -mode U -oU "$RD/urls/waymore.txt" -p 2 -r 2 2>>"$RD/logs/waymore.log"
  wm_exit=$?
  set -e
  echo "ℹ️ waymore attempt 1 exit=${wm_exit} lines=$(wc -l < "$RD/urls/waymore.txt" 2>/dev/null || echo 0)" | tee -a "$RD/logs/waymore.log"
  if [ ! -s "$RD/urls/waymore.txt" ]; then
    echo "⚠️ waymore empty after attempt 1 — retry (timeout=${WM_T2}s, -p 3) without API keys..." | tee -a "$RD/logs/waymore.log"
    sleep 5
    set +e
    timeout "$WM_T2" waymore -i "$TARGET" -mode U -oU "$RD/urls/waymore.txt" -p 3 -r 3 2>>"$RD/logs/waymore.log"
    wm_exit2=$?
    set -e
    echo "ℹ️ waymore attempt 2 exit=${wm_exit2} lines=$(wc -l < "$RD/urls/waymore.txt" 2>/dev/null || echo 0)" | tee -a "$RD/logs/waymore.log"
  fi
  if [ ! -s "$RD/urls/waymore.txt" ]; then
    find /tmp/waymore_out -type f \( -name '*.txt' -o -name '*urls*' \) -exec cat {} + 2>/dev/null \
      | grep -Eo 'https?://[^[:space:]]+' | sort -u > "$RD/urls/waymore.txt" || true
  fi
  sort -u "$RD/urls/waymore.txt" -o "$RD/urls/waymore.txt" 2>/dev/null || true
else
  echo "⚠️ waymore not installed - skipping" | tee -a "$RD/logs/waymore.log"
fi
echo "ℹ️ waymore URLs: $(wc -l < "$RD/urls/waymore.txt" 2>/dev/null || echo 0)"
echo "🔍 Katana..."
KATANA_LIST="$RD/live/hostname_targets.txt"; [ -s "$KATANA_LIST" ] || KATANA_LIST="$RD/live/expensive_targets.txt"; [ -s "$KATANA_LIST" ] || KATANA_LIST="$RD/live/scan_order.txt"
{
  cat "$KATANA_LIST" 2>/dev/null
  cat "$RD/live/critical_seeds.txt" 2>/dev/null
  echo "https://$TARGET"
  echo "https://www.$TARGET"
  echo "https://onlinedoctor.$TARGET"
  echo "https://photo.$TARGET"
} | awk 'NF && !seen[$0]++' > /tmp/katana_in.txt
[ -s /tmp/katana_in.txt ] && timeout $(scale_timeout 480) proxychains4 -q katana -list /tmp/katana_in.txt -H "User-Agent: $SCAN_USER_AGENT" "${AUTH_ARGS[@]}" -silent -depth 3 -jc -jsl -kf all -d 4 -o "$RD/urls/katana.txt" 2>>"$RD/logs/katana.log" || true
katana_n=$(wc -l < "$RD/urls/katana.txt" 2>/dev/null || echo 0)
if [ "${katana_n:-0}" -lt 50 ] && [ -s /tmp/katana_in.txt ]; then
  echo "⚠️ katana via Tor weak ($katana_n URLs) — DIRECT retry on crawl seeds..."
  timeout $(scale_timeout 420) katana -list /tmp/katana_in.txt -H "User-Agent: $SCAN_USER_AGENT" "${AUTH_ARGS[@]}" -silent -depth 3 -jc -jsl -kf all -d 4 -o /tmp/katana_direct.txt 2>>"$RD/logs/katana.log" || true
  cat /tmp/katana_direct.txt 2>/dev/null >> "$RD/urls/katana.txt" || true
  sort -u "$RD/urls/katana.txt" -o "$RD/urls/katana.txt" 2>/dev/null || true
fi
echo "ℹ️ katana URLs: $(wc -l < "$RD/urls/katana.txt" 2>/dev/null || echo 0)"
echo "🔍 Hakrawler (independent crawler - different JS/link parser than katana, catches URLs katana's config misses)..."
HAK_LIST="$RD/live/hostname_targets.txt"; [ -s "$HAK_LIST" ] || HAK_LIST="$RD/live/expensive_targets.txt"; [ -s "$HAK_LIST" ] || HAK_LIST="$RD/live/scan_order.txt"
{
  cat "$HAK_LIST" 2>/dev/null
  cat "$RD/live/critical_seeds.txt" 2>/dev/null
} | awk 'NF && !seen[$0]++' > /tmp/hak_in.txt
if command -v hakrawler >/dev/null 2>&1 && [ -s /tmp/hak_in.txt ]; then
  timeout $(scale_timeout 180) proxychains4 -q bash -c "cat '/tmp/hak_in.txt' | hakrawler -subs -u -insecure -t 12 -timeout 12" > "$RD/urls/hakrawler.txt" 2>>"$RD/logs/hakrawler.log" || true
  hak_n=$(wc -l < "$RD/urls/hakrawler.txt" 2>/dev/null || echo 0)
  if [ "${hak_n:-0}" -lt 30 ]; then
    echo "⚠️ hakrawler via Tor weak ($hak_n) — DIRECT retry..."
    timeout $(scale_timeout 150) bash -c "cat '/tmp/hak_in.txt' | hakrawler -subs -u -insecure -t 12 -timeout 12" >> "$RD/urls/hakrawler.txt" 2>>"$RD/logs/hakrawler.log" || true
    sort -u "$RD/urls/hakrawler.txt" -o "$RD/urls/hakrawler.txt" 2>/dev/null || true
  fi
else
  echo "⚠️ hakrawler not installed or no live hosts - skipping"
  touch "$RD/urls/hakrawler.txt"
fi
echo "ℹ️ hakrawler URLs: $(wc -l < "$RD/urls/hakrawler.txt" 2>/dev/null || echo 0)"
echo "🔍 Gospider..."
: > "$RD/urls/gospider.txt"
GS_LIST="$RD/live/hostname_targets.txt"; [ -s "$GS_LIST" ] || GS_LIST="$RD/live/expensive_targets.txt"; [ -s "$GS_LIST" ] || GS_LIST="$RD/live/scan_order.txt"
{
  cat "$GS_LIST" 2>/dev/null
  cat "$RD/live/critical_seeds.txt" 2>/dev/null
} | awk 'NF && !seen[$0]++' > /tmp/gs_in.txt
if command -v gospider >/dev/null 2>&1 && [ -s /tmp/gs_in.txt ]; then
  timeout $(scale_timeout 240) proxychains4 -q gospider -S /tmp/gs_in.txt -t 8 -d 3 --js --sitemap --robots -a -w -c 8 2>>"$RD/logs/gospider.log" | grep -Eo 'https?://[^[:space:]]+' | sort -u > "$RD/urls/gospider.txt" || true
  gs_n=$(wc -l < "$RD/urls/gospider.txt" 2>/dev/null || echo 0)
  if [ "${gs_n:-0}" -lt 50 ]; then
    echo "⚠️ gospider via Tor weak ($gs_n) — DIRECT retry..."
    timeout $(scale_timeout 200) gospider -S /tmp/gs_in.txt -t 8 -d 3 --js --sitemap --robots -a -w -c 8 2>>"$RD/logs/gospider.log" | grep -Eo 'https?://[^[:space:]]+' | sort -u >> "$RD/urls/gospider.txt" || true
    sort -u "$RD/urls/gospider.txt" -o "$RD/urls/gospider.txt" 2>/dev/null || true
  fi
else
  echo "⚠️ gospider skipped"
fi
echo "ℹ️ gospider: $(wc -l < "$RD/urls/gospider.txt" 2>/dev/null || echo 0)"
echo "🔍 urlscan.io passive (often works when archive.org rate-limits GitHub runner IPs)..."
: > "$RD/urls/urlscan.txt"
# Free search endpoint, no API key required for basic domain search
curl -s --max-time 25 -H "User-Agent: $SCAN_USER_AGENT" \
  "https://urlscan.io/api/v1/search/?q=domain:$TARGET&size=100" 2>>"$RD/logs/urlscan.log" \
  | jq -r '.results[]?.page.url // empty' 2>/dev/null | grep -E '^https?://' | sort -u > "$RD/urls/urlscan.txt" || true
echo "ℹ️ urlscan.io URLs: $(wc -l < "$RD/urls/urlscan.txt" 2>/dev/null || echo 0)"

# --- CDX JS-only pass (high-signal for source maps / bundles) ---
echo "🔍 CDX JS-focused harvest..."
: > "$RD/urls/wayback_js.txt"
curl -sL --max-time 90 \
  "https://web.archive.org/cdx/search/cdx?url=$TARGET/*&output=text&fl=original&collapse=urlkey&filter=mimetype:application/javascript&limit=10000" \
  2>>"$RD/logs/wayback.log" | grep -Eo 'https?://[^[:space:]"]+' >> "$RD/urls/wayback_js.txt" || true
curl -sL --max-time 90 \
  "https://web.archive.org/cdx/search/cdx?url=$TARGET/*.js*&output=text&fl=original&collapse=urlkey&limit=10000" \
  2>>"$RD/logs/wayback.log" | grep -Eo 'https?://[^[:space:]"]+' >> "$RD/urls/wayback_js.txt" || true
sort -u -o "$RD/urls/wayback_js.txt" "$RD/urls/wayback_js.txt" 2>/dev/null || true
echo "ℹ️ CDX JS URLs: $(wc -l < "$RD/urls/wayback_js.txt" 2>/dev/null || echo 0)"

# --- AlienVault OTX (always, additive — not only when wayback empty) ---
# OTX keeps a SEPARATE indicator namespace per type: asking /indicators/domain/
# for 127.0.0.1 can only ever answer "no data", which is indistinguishable from a
# target OTX has never seen. On run 49539146847 the stage printed 0 for that reason.
# The indicator type is chosen from the target, and the HTTP status is recorded so a
# refused request is not reported as an empty source.
echo "🔍 AlienVault OTX URL list..."
: > "$RD/urls/otx.txt"
mkdir -p "$RD/logs"
OTX_INDICATOR="domain"
case "$TARGET" in
  *:*) OTX_INDICATOR="IPv6" ;;
  *[0-9].[0-9]*)
    if printf '%s' "$TARGET" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then OTX_INDICATOR="IPv4"; fi
    ;;
esac
OTX_HTTP=$(curl -sL --max-time 35 -o "$RD/.tmp/otx_response.json" -w '%{http_code}' \
  "https://otx.alienvault.com/api/v1/indicators/${OTX_INDICATOR}/$TARGET/url_list?limit=500" \
  2>>"$RD/logs/otx.log" || echo 000)
jq -r '.url_list[]?.url // empty' "$RD/.tmp/otx_response.json" 2>/dev/null \
  | grep -Eo 'https?://[^[:space:]"]+' | sort -u > "$RD/urls/otx.txt" || true
echo "otx indicator=${OTX_INDICATOR} http=${OTX_HTTP:-000} urls=$(wc -l < "$RD/urls/otx.txt" 2>/dev/null || echo 0)" >> "$RD/logs/otx.log"
echo "ℹ️ OTX URLs (${OTX_INDICATOR}, http=${OTX_HTTP:-000}): $(wc -l < "$RD/urls/otx.txt" 2>/dev/null || echo 0)"

# --- HTML page scrape: extract script/link/src/href from interesting hosts ---
# Gap: JS list was only URLs ending in .js from archives. Real apps load
# bundles via <script src> on HTML pages — scrape those from top hosts.
echo "🔍 HTML endpoint/JS extraction from prioritized hosts..."
: > "$RD/urls/html_extract.txt"
# The list matters as much as the scrape: hostname_targets.txt carries a scheme and a
# host but NO PORT, so on a lab serving http on 127.0.0.1:<port> every fetch went to
# https://host/ and failed, and the stage reported "0" as if the pages had no links.
# scan_order.txt and live.txt are the probing stage's own URLs, scheme and port intact.
HTML_LIST="$RD/live/scan_order.txt"; [ -s "$HTML_LIST" ] || HTML_LIST="$RD/live/live.txt"
[ -s "$HTML_LIST" ] || HTML_LIST="$RD/live/hostname_targets.txt"
[ -s "$HTML_LIST" ] || HTML_LIST="$RD/live/expensive_targets.txt"
html_attempted=0
html_fetched=0
html_failed=0
if [ -s "$HTML_LIST" ]; then
  head -20 "$HTML_LIST" > /tmp/html_scrape_hosts.txt
  # Always include apex roots
  echo "https://$TARGET/" >> /tmp/html_scrape_hosts.txt
  echo "https://www.$TARGET/" >> /tmp/html_scrape_hosts.txt
  sort -u -o /tmp/html_scrape_hosts.txt /tmp/html_scrape_hosts.txt
  while IFS= read -r host; do
    host="$(echo "$host" | tr -d '\r' | xargs)"; [ -z "$host" ] && continue
    # normalize to URL with path
    case "$host" in
      http://*|https://*) page="$host" ;;
      *) page="https://$host/" ;;
    esac
    case "$page" in
      */) ;;
      *) page="${page}/" ;;
    esac
    html_attempted=$((html_attempted + 1))
    body=$(proxychains4 -q curl -sk --max-time 12 -H "User-Agent: $SCAN_USER_AGENT" "$page" 2>/dev/null || true)
    [ -n "$body" ] || body=$(curl -sk --max-time 10 -H "User-Agent: $SCAN_USER_AGENT" "$page" 2>/dev/null || true)
    if [ -n "$body" ]; then html_fetched=$((html_fetched + 1)); else html_failed=$((html_failed + 1)); continue; fi
    # Safe extract (run#14: nested quotes caused exit 2 syntax error)
    printf '%s\n' "$body" | grep -oE 'https?://[^ ]+' >> "$RD/urls/html_extract.txt" 2>/dev/null || true
    printf '%s\n' "$body" | grep -oiE 'src=/[^ >]+' | sed 's/^[Ss][Rr][Cc]=//' | while IFS= read -r ref; do
      [ -z "$ref" ] && continue
      echo "${page%/}$ref"
    done >> "$RD/urls/html_extract.txt" 2>/dev/null || true
  done < /tmp/html_scrape_hosts.txt
  sort -u -o "$RD/urls/html_extract.txt" "$RD/urls/html_extract.txt" 2>/dev/null || true
fi
printf 'attempted=%s fetched=%s failed=%s urls=%s list=%s\n' \
  "${html_attempted:-0}" "${html_fetched:-0}" "${html_failed:-0}" \
  "$(wc -l < "$RD/urls/html_extract.txt" 2>/dev/null || echo 0)" \
  "$(basename "${HTML_LIST:-none}")" > "$RD/meta/html_extract_status.txt" 2>/dev/null || true
echo "ℹ️ HTML-extracted URLs: $(wc -l < "$RD/urls/html_extract.txt" 2>/dev/null || echo 0) (attempted=${html_attempted:-0} fetched=${html_fetched:-0} failed=${html_failed:-0} list=$(basename "${HTML_LIST:-none}"))"

echo "🔍 robots.txt / sitemap.xml (cheap, often lists paths the owner didn't want indexed)..."
: > "$RD/urls/robots_sitemap.txt"
ROBOTS_LIST="$RD/live/scan_order.txt"; [ -s "$ROBOTS_LIST" ] || ROBOTS_LIST="$RD/live/live.txt"
if [ -s "$ROBOTS_LIST" ]; then
  mode="${HUNTING_MODE:-normal}"
  budget=$({ [ "$mode" = "light" ] && echo 90; } || { [ "$mode" = "aggressive" ] && echo 400; } || echo 200)
  total=$(wc -l < "$ROBOTS_LIST")
  i=0
  SECONDS=0
  while IFS= read -r host; do
    host="$(echo "$host" | tr -d '\r' | xargs)"; [ -z "$host" ] && continue
    if [ "$SECONDS" -ge "$budget" ]; then
      echo "⏱️ robots.txt/sitemap.xml: time budget reached after $i/$total host(s)"
      break
    fi
    i=$((i+1))
    proxychains4 -q curl -sk --max-time 6 -H "User-Agent: $SCAN_USER_AGENT" "${host}/robots.txt" 2>/dev/null | grep -iE '^(dis)?allow:' | sed -E 's/^[^:]*:[ \t]*//' | grep -v '^\s*$' | sed "s#^#${host}#" >> "$RD/urls/robots_sitemap.txt" || true
    proxychains4 -q curl -sk --max-time 6 -H "User-Agent: $SCAN_USER_AGENT" "${host}/sitemap.xml" 2>/dev/null | grep -oE '<loc>[^<]+</loc>' | sed -E 's/<\/?loc>//g' >> "$RD/urls/robots_sitemap.txt" || true
  done < "$ROBOTS_LIST"
fi
echo "🔄 Merging..."
: > /tmp/urls_merged.txt
for src in wayback wayback_js gau waymore katana hakrawler gospider urlscan otx html_extract robots_sitemap; do
  f="$RD/urls/${src}.txt"
  [ -s "$f" ] && cat "$f" >> /tmp/urls_merged.txt
done
sort -u -o /tmp/urls_merged.txt /tmp/urls_merged.txt 2>/dev/null || true
# Last-resort seed: if every passive/active URL source failed (superdrug
# regression: 549→0), at least put live host roots into all.txt so JS
# discovery and downstream param hunting are not totally starved.
# Always add prioritized host roots (additive) so active surface is never missing
SEED_LIST="$RD/live/hostname_targets.txt"; [ -s "$SEED_LIST" ] || SEED_LIST="$RD/live/expensive_targets.txt"
[ -s "$SEED_LIST" ] || SEED_LIST="$RD/live/scan_order.txt"
[ -s "$SEED_LIST" ] || SEED_LIST="$RD/live/live.txt"
if [ -s "$SEED_LIST" ]; then
  while IFS= read -r h; do
    h="$(echo "$h" | tr -d '\r' | xargs)"; [ -z "$h" ] && continue
    echo "$h" >> /tmp/urls_merged.txt
    echo "${h}/" >> /tmp/urls_merged.txt
    echo "${h}/robots.txt" >> /tmp/urls_merged.txt
    echo "${h}/sitemap.xml" >> /tmp/urls_merged.txt
    echo "${h}/.well-known/security.txt" >> /tmp/urls_merged.txt
  done < "$SEED_LIST"
fi
sort -u -o /tmp/urls_merged.txt /tmp/urls_merged.txt 2>/dev/null || true
merged_n=$(wc -l < /tmp/urls_merged.txt 2>/dev/null || echo 0)
echo "ℹ️ Merged URL candidates before uro: $merged_n"
# BUGFIX (2026-09-16): write the raw merge to all.txt *before* the slow uro
# pass, not just after it. Confirmed on binance.com (8,728 live hosts,
# TIMEOUT_SCALE=2): wayback.txt alone had 311KB of real data, but this
# step's timeout-minutes killed the whole run somewhere after the merge
# loop - all.txt was still sitting at its initial empty `touch` because
# nothing had written to it yet at that point, so all that wayback data
# never made it to disk. uro (dedup/normalize) can still improve on this
# below, but if it's slow or the step gets killed first, this early write
# means all.txt already has real content instead of nothing.
[ -s /tmp/urls_merged.txt ] && cp /tmp/urls_merged.txt "$RD/urls/all.txt"
timeout 90 uro < /tmp/urls_merged.txt > /tmp/urls_uro.txt 2>/dev/null || true
if [ -s /tmp/urls_uro.txt ]; then
  cp /tmp/urls_uro.txt "$RD/urls/all.txt"
  echo "✅ Total URLs after uro: $(wc -l < "$RD/urls/all.txt")"
else
  cp /tmp/urls_merged.txt "$RD/urls/all.txt"
  echo "⚠️ uro empty — keeping merged URLs in all.txt: $(wc -l < "$RD/urls/all.txt")"
fi
if [ ! -s "$RD/urls/all.txt" ] && [ -s /tmp/urls_merged.txt ]; then
  cp /tmp/urls_merged.txt "$RD/urls/all.txt"
  echo "⚠️ Safety restore all.txt from merge"
fi
echo "✅ Final all.txt: $(wc -l < "$RD/urls/all.txt" 2>/dev/null || echo 0) URLs"

# gf runs after url_priority_filter (prefer priority_params) — see below

# High-value URL shortlist for hunters (params, admin, api, config, backup, js.map)
: > "$RD/urls/juicy.txt"
if [ -s "$RD/urls/all.txt" ]; then
  grep -iE '[?&](id|user|account|order|file|path|url|redirect|next|data|token|key|secret|query|search)=' "$RD/urls/all.txt" >> "$RD/urls/juicy.txt" || true
  grep -iE '/(admin|api|graphql|internal|debug|swagger|actuator|manage|console|backend)/' "$RD/urls/all.txt" >> "$RD/urls/juicy.txt" || true
  grep -iE '\.(map|json|xml|sql|bak|old|config|env)(\?|$)' "$RD/urls/all.txt" >> "$RD/urls/juicy.txt" || true
  sort -u -o "$RD/urls/juicy.txt" "$RD/urls/juicy.txt" 2>/dev/null || true
fi
echo "✅ Juicy URLs (params/admin/api/config): $(wc -l < "$RD/urls/juicy.txt" 2>/dev/null || echo 0)"

# Methodology classification (grep-only, no new tools)
if [ -s "$RD/urls/all.txt" ]; then
  grep -iE '\.js(\?|#|$)' "$RD/urls/all.txt" | grep -ivE '\.json' | sort -u > "$RD/urls/js_urls.txt" || true
  grep -iE '\.(json|xml|graphql|gql)(\?|#|$)|/graphql|/api/v[0-9]' "$RD/urls/all.txt" | sort -u > "$RD/urls/api_urls.txt" || true
  grep -iE 'login|signin|auth|oauth|reset|password|sso' "$RD/urls/all.txt" | sort -u > "$RD/urls/login_flows.txt" || true
  grep -iE 'admin|dashboard|internal|manage|console|panel' "$RD/urls/all.txt" | sort -u > "$RD/urls/admin_panels.txt" || true
  grep -iE 'upload|file|download|media|attachment' "$RD/urls/all.txt" | sort -u > "$RD/urls/file_uploads.txt" || true
  grep -iE '\.(env|bak|backup|old|sql|log|config|cfg|yml|yaml|pem|key|git|htaccess|zip|tar|gz|dump)(\?|#|$)' "$RD/urls/all.txt" | sort -u > "$RD/urls/sensitive_files.txt" || true
  grep -E '=' "$RD/urls/all.txt" | sort -u > "$RD/urls/params.txt" || true
  for f in js_urls api_urls login_flows admin_panels file_uploads sensitive_files params; do
    [ -f "$RD/urls/${f}.txt" ] && [ ! -s "$RD/urls/${f}.txt" ] && rm -f "$RD/urls/${f}.txt" || true
  done
  echo "📁 Classified: js=$(wc -l < "$RD/urls/js_urls.txt" 2>/dev/null || echo 0) api=$(wc -l < "$RD/urls/api_urls.txt" 2>/dev/null || echo 0) admin=$(wc -l < "$RD/urls/admin_panels.txt" 2>/dev/null || echo 0) login=$(wc -l < "$RD/urls/login_flows.txt" 2>/dev/null || echo 0) sensitive=$(wc -l < "$RD/urls/sensitive_files.txt" 2>/dev/null || echo 0) params=$(wc -l < "$RD/urls/params.txt" 2>/dev/null || echo 0)"
fi
# Wide-collect priority filter (keep important paths; does not shrink all.txt)
if [ -s "$RD/urls/all.txt" ] || [ -s "$RD/urls/wayback.txt" ]; then
  python3 scripts/url_priority_filter.py "$RD" 2>>"$RD/logs/url_priority_filter.log" || \
    echo "⚠️ url_priority_filter soft-failed" | tee -a "$RD/logs/url_priority_filter.log"
else
  echo "ℹ️ skip url_priority_filter (no URL inputs)"
fi

# Bounded katana on priority hosts, then REFRESH priority so gf/PI see new paths
if command -v katana >/dev/null && [ -s "$RD/urls/priority_high.txt" ]; then
  echo "🕷️ Priority-host katana (bounded)..."
  python3 scripts/priority_katana_bounded.py --results-dir "$RD" \
    2>>"$RD/logs/katana_priority.log" || echo "⚠️ priority katana soft-failed"
  if [ -s "$RD/urls/all.txt" ]; then
    echo "🔄 Re-run url_priority_filter after priority katana..."
    python3 scripts/url_priority_filter.py "$RD" 2>>"$RD/logs/url_priority_filter.log" || true
  fi
fi

echo "🎯 gf patterns on priority_params (fallback: capped all.txt)..."
: > "$RD/urls/gf_categorized.txt"
GF_SRC=""
if [ -s "$RD/urls/priority_params.txt" ]; then
  GF_SRC="$RD/urls/priority_params.txt"
elif [ -s "$RD/urls/priority_high.txt" ]; then
  head -n 50000 "$RD/urls/priority_high.txt" > /tmp/gf_src.txt 2>/dev/null || true
  GF_SRC=/tmp/gf_src.txt
elif [ -s "$RD/urls/all.txt" ]; then
  head -n 80000 "$RD/urls/all.txt" > /tmp/gf_src.txt 2>/dev/null || true
  GF_SRC=/tmp/gf_src.txt
fi
if [ -n "$GF_SRC" ] && [ -s "$GF_SRC" ] && command -v gf >/dev/null; then
  for pat in xss sqli ssrf lfi ssti idor redirect; do
    timeout 45 gf "$pat" < "$GF_SRC" 2>/dev/null | sed "s/^/[$pat] /" >> "$RD/urls/gf_categorized.txt" || true
  done
  sort -u -o "$RD/urls/gf_categorized.txt" "$RD/urls/gf_categorized.txt"
fi
echo "✅ gf-categorized candidates: $(wc -l < "$RD/urls/gf_categorized.txt" 2>/dev/null || echo 0) (src=$(basename "${GF_SRC:-none}"))"

echo "📊 URL source breakdown: wayback=$(wc -l < "$RD/urls/wayback.txt" 2>/dev/null || echo 0) js_cdx=$(wc -l < "$RD/urls/wayback_js.txt" 2>/dev/null || echo 0) otx=$(wc -l < "$RD/urls/otx.txt" 2>/dev/null || echo 0) urlscan=$(wc -l < "$RD/urls/urlscan.txt" 2>/dev/null || echo 0) katana=$(wc -l < "$RD/urls/katana.txt" 2>/dev/null || echo 0) html=$(wc -l < "$RD/urls/html_extract.txt" 2>/dev/null || echo 0) all=$(wc -l < "$RD/urls/all.txt" 2>/dev/null || echo 0)"

# --- Non-IP: record per-source health (operator honesty; not IP remediation) ---
# Passive empty while active crawl has data must not read as "target has no history".
mkdir -p "$RD/meta"
python3 - "$RD" << 'PYHEALTH'
import json, os, re, sys
rd = sys.argv[1]
urls = os.path.join(rd, "urls")
logs = os.path.join(rd, "logs")

def count(name):
    p = os.path.join(urls, name)
    if not os.path.isfile(p):
        return 0
    n = 0
    with open(p, errors="replace") as f:
        for line in f:
            if line.strip():
                n += 1
    return n

def log_blob(name):
    p = os.path.join(logs, name)
    if not os.path.isfile(p):
        return ""
    try:
        return open(p, errors="replace").read()[-8000:]
    except OSError:
        return ""

def classify(name, n, logname):
    blob = log_blob(logname).lower()
    if n > 0:
        return "OK", f"count={n}"
    # Failure signals (config/timeout/keys) — not "clean target"
    if "killed by timeout" in blob or "signal: killed" in blob:
        return "SOURCE_FAILED", "timeout"
    if "config file" in blob and "not found" in blob and name == "gau":
        # config now written; still empty → provider/network (IP deferred)
        return "SOURCE_EMPTY", "no_results_after_retry"
    # Prefer network/provider failure over optional-key noise (#176 labeled
    # missing_api_keys while waymore works without keys when providers respond).
    if "connection error" in blob or "connection refused" in blob:
        return "SOURCE_FAILED", "provider_connection_error"
    if "access denied" in blob or "unable to get links" in blob:
        return "SOURCE_FAILED", "provider_blocked_or_denied"
    if "no value for" in blob and "api_key" in blob and name == "waymore":
        # Keys optional — only note after network signals; empty may still be providers
        pass
    elif "no value for" in blob and "api_key" in blob:
        return "SOURCE_FAILED", "missing_api_keys"
    if "not installed" in blob or (name == "waymore" and not blob and n == 0):
        # waymore may log to waymore.log only
        if "not installed" in blob:
            return "SOURCE_FAILED", "not_installed"
    if n == 0:
        return "SOURCE_EMPTY", "zero_urls"
    return "OK", f"count={n}"

sources = {}
# otx, js_cdx (wayback_js), html_extract and urlscan produce a count the run reports,
# so they belong in this table. Leaving them out meant a zero from any of them could
# not be told apart from a source that was never asked - the same defect the note at
# the bottom of this file exists to prevent.
for fname, logname in (
    ("gau.txt", "gau.log"),
    ("waymore.txt", "waymore.log"),
    ("wayback.txt", "wayback.log"),
    ("wayback_js.txt", "wayback.log"),
    ("gospider.txt", "gospider.log"),
    ("katana.txt", "katana.log"),
    ("otx.txt", "otx.log"),
    ("html_extract.txt", "html_extract.log"),
    ("urlscan.txt", "urlscan.log"),
    ("hakrawler.txt", "hakrawler.log"),
):
    n = count(fname)
    st, detail = classify(fname.replace(".txt", ""), n, logname)
    # OTX: the HTTP status decides between "asked and got nothing" and "refused".
    if fname == "otx.txt":
        m = re.search(r"http=(\d{3})", log_blob("otx.log"))
        code = m.group(1) if m else "000"
        if n == 0 and code != "200":
            st, detail = "SOURCE_FAILED", f"http_{code}"
        elif n == 0:
            st, detail = "SOURCE_EMPTY", f"no_urls_for_indicator_http_{code}"
    # html_extract: a page that never loaded is not a page with no links in it.
    if fname == "html_extract.txt":
        try:
            stxt = open(os.path.join(rd, "meta", "html_extract_status.txt")).read().strip()
        except Exception:
            stxt = ""
        if stxt:
            kv = dict(p.split("=", 1) for p in stxt.split() if "=" in p)
            if n == 0 and int(kv.get("attempted", "0") or 0) > 0 and int(kv.get("fetched", "0") or 0) == 0:
                st, detail = "SOURCE_FAILED", "no_page_fetched_" + stxt.replace(" ", "_")
            elif n == 0:
                st, detail = "SOURCE_EMPTY", stxt.replace(" ", "_")
    # active crawlers empty is different from passive archive empty
    if fname in ("gospider.txt", "katana.txt") and n > 0:
        st, detail = "OK", f"count={n}"
    sources[fname.replace(".txt", "")] = {"count": n, "status": st, "detail": detail}

all_n = count("all.txt")
passive_failed = [
    k for k, v in sources.items()
    if k in ("gau", "waymore", "wayback", "wayback_js") and v["status"] == "SOURCE_FAILED"
]
passive_empty = [
    k for k, v in sources.items()
    if k in ("gau", "waymore", "wayback", "wayback_js") and v["status"] in ("SOURCE_EMPTY", "SOURCE_FAILED")
]
out = {
    "schema": "bugbountyci.url_sources_health.v1",
    "all_txt": all_n,
    "sources": sources,
    "passive_failed": passive_failed,
    "passive_empty_or_failed": passive_empty,
    "note": "SOURCE_FAILED/EMPTY is not evidence the target is clean. IP/provider blocks are recorded for operator review; remediation of blocked IPs is separate.",
}
path = os.path.join(rd, "meta", "url_sources_health.json")
with open(path, "w") as f:
    json.dump(out, f, indent=2)
print(f"[url_sources_health] wrote {path} passive_failed={passive_failed}")
PYHEALTH

# --- When a passive collector came back empty, ask the providers why ----------------
# SOURCE_EMPTY / SOURCE_FAILED says the collector produced nothing; it cannot say
# whether the providers hold records, have started demanding a key, or were unreachable
# from this runner. Three different facts, and only the last two make the stage broken.
# One bounded request per provider, only when a collector is empty.
EMPTY_SOURCES=""
for _s in wayback wayback_js gau waymore otx urlscan; do
  [ -s "$RD/urls/${_s}.txt" ] || EMPTY_SOURCES="${EMPTY_SOURCES:+$EMPTY_SOURCES,}$_s"
done
if [ -n "$EMPTY_SOURCES" ] && [ -f scripts/passive_provider_probe.py ]; then
  echo "🔎 passive collectors empty (${EMPTY_SOURCES}) — asking the providers whether they hold anything for ${TARGET}..."
  python3 scripts/passive_provider_probe.py --results-dir "$RD" --target "$TARGET" \
    --sources "$EMPTY_SOURCES" 2>>"$RD/logs/passive_provider_probe.log" \
    || echo "⚠️ provider probe soft-failed — the empty collectors below say so"
fi

# --- The state of every collector, in the one vocabulary the run uses ---------------
# status/detail are kept for the consumers that already read them (quality gate,
# exports); state/missing/reason are what the funnel row prints.
python3 - "$RD" << 'PYSTATES'
import json, os, re, sys
rd = sys.argv[1]
sys.path.insert(0, "scripts")
try:
    from passive_provider_probe import verdict_for_source, SOURCE_PROVIDERS
except Exception:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "scripts"))
    from passive_provider_probe import verdict_for_source, SOURCE_PROVIDERS

path = os.path.join(rd, "meta", "url_sources_health.json")
try:
    health = json.load(open(path))
except Exception:
    raise SystemExit(0)
sources = health.get("sources") or {}


def read_json(rel, default=None):
    try:
        return json.load(open(os.path.join(rd, rel)))
    except Exception:
        return default if default is not None else {}


def read_text(rel):
    try:
        return open(os.path.join(rd, rel), errors="replace").read()
    except OSError:
        return ""


probe = read_json("meta/passive_provider_probe.json", {})
providers = probe.get("providers") or {}
gau_run = read_json("meta/gau_run.json", {})
html_status = read_text("meta/html_extract_status.txt").strip()
live_hosts = sum(1 for l in read_text("live/live.txt").splitlines() if l.strip())

LEGACY = {"OK": "ok", "SOURCE_EMPTY": "empty", "SOURCE_FAILED": "broken"}


def passive_state(name):
    verdict = verdict_for_source(0, providers, SOURCE_PROVIDERS.get(name, ["wayback"]))
    return verdict["state"], list(verdict.get("missing") or []), verdict["reason"]


for name, rec in sources.items():
    n = int(rec.get("count") or 0)
    if n > 0:
        rec["state"], rec["missing"], rec["reason"] = "ok", [], "count=%d" % n
        continue
    if name == "gau":
        e1 = str(gau_run.get("exit1") or "")
        e2 = str(gau_run.get("exit2") or "")
        if e1 in ("127", "") and e2 in ("127", ""):
            rec["state"], rec["missing"], rec["reason"] = "not_configured", ["gau"], "gau is not installed in this run"
        elif "124" in (e1, e2):
            rec["state"], rec["missing"], rec["reason"] = "broken", [], "gau was killed at its cap (exit 124) before it finished one pass"
        elif e1 not in ("0", "") or e2 not in ("0", ""):
            rec["state"], rec["missing"], rec["reason"] = "broken", [], "gau exited %s/%s with no output" % (e1 or "n/a", e2 or "n/a")
        else:
            rec["state"], rec["missing"], rec["reason"] = passive_state("gau")
        continue
    if name == "otx":
        m = re.search(r"http=(\d{3})", read_text("logs/otx.log"))
        code = m.group(1) if m else "000"
        if code in ("401", "403"):
            rec["state"], rec["missing"], rec["reason"] = "not_configured", ["OTX_API_KEY"], (
                "the OTX API answered %s authentication required, so this stage measured nothing" % code)
        elif code == "000":
            rec["state"], rec["missing"], rec["reason"] = "broken", [], "the OTX API could not be reached from this runner"
        else:
            rec["state"], rec["missing"], rec["reason"] = passive_state("otx")
        continue
    if name == "html_extract":
        kv = dict(p.split("=", 1) for p in html_status.split() if "=" in p) if html_status else {}
        attempted = int(kv.get("attempted", "0") or 0)
        fetched = int(kv.get("fetched", "0") or 0)
        if attempted == 0:
            rec["state"], rec["missing"], rec["reason"] = "absent", [], "there was no live host list to scrape"
        elif fetched == 0:
            rec["state"], rec["missing"], rec["reason"] = "broken", [], (
                "all %d host(s) failed to fetch - the pages were never read" % attempted)
        else:
            rec["state"], rec["missing"], rec["reason"] = "empty", [], (
                "%d of %d host(s) fetched and their pages carried no extractable link" % (fetched, attempted))
        continue
    if name in ("katana", "hakrawler", "gospider"):
        if live_hosts == 0:
            rec["state"], rec["missing"], rec["reason"] = "absent", [], "no live hosts to crawl"
        else:
            rec["state"], rec["missing"], rec["reason"] = "broken", [], (
                "crawled %d live host(s) and returned no URL" % live_hosts)
        continue
    if name in SOURCE_PROVIDERS:
        rec["state"], rec["missing"], rec["reason"] = passive_state(name)
        continue
    # anything else keeps the legacy pair, mapped
    rec["state"] = LEGACY.get(str(rec.get("status") or "").upper(), "broken")
    rec["missing"] = []
    rec["reason"] = str(rec.get("detail") or "")

health["schema"] = "bugbountyci.url_sources_health.v2"
health["states"] = {k: v.get("state") for k, v in sources.items()}
health["note"] = ("state is one of not_configured / broken / empty / absent / ok. "
                  "not_configured and broken are not evidence about the target; empty is a "
                  "measurement; absent means the collector never reported.")
json.dump(health, open(path, "w"), indent=2)
print("📋 URL collector states (a number alone cannot say which kind of zero it is):")
for k in sorted(sources):
    v = sources[k]
    cell = v["state"]
    if v["state"] == "not_configured":
        cell = "not_configured (%s)" % ", ".join(v.get("missing") or [])
    elif v["state"] == "ok":
        cell = "ok (%d)" % v["count"]
    print("   %-12s %-22s %s" % (k, cell, v.get("reason", "")))
PYSTATES

# Phase status
if type write_phase_status >/dev/null 2>&1; then
  _u=$(safe_count "$RD/urls/all.txt" 2>/dev/null || echo 0)
  _passive_note=""
  if [ -f "$RD/meta/url_sources_health.json" ]; then
    _passive_note=$(python3 -c "import json;d=json.load(open('$RD/meta/url_sources_health.json'));print(','.join(d.get('passive_empty_or_failed') or []) or 'none')" 2>/dev/null || echo "")
  fi
  if [ "${_u:-0}" -eq 0 ] 2>/dev/null; then
    # A zero in all.txt is only "empty" when the collectors that ran can explain it.
    _broken=$(python3 -c "import json;d=json.load(open('$RD/meta/url_sources_health.json'));print(','.join(sorted(k for k,v in (d.get('sources') or {}).items() if v.get('state')=='broken')) or '')" 2>/dev/null || echo "")
    if [ -n "$_broken" ]; then
      write_phase_status "$RD" "url_collection" "error" "zero URLs in all.txt; broken collector(s): ${_broken}"
    else
      write_phase_status "$RD" "url_collection" "empty" "zero URLs in all.txt; every collector that ran is empty for this target"
    fi
  elif [ -n "$_passive_note" ] && [ "$_passive_note" != "none" ]; then
    write_phase_status "$RD" "url_collection" "ok" "urls=${_u}; passive_weak=${_passive_note}"
  else
    write_phase_status "$RD" "url_collection" "ok" "urls=${_u}"
  fi
fi

# Integration quality bar (Q2–Q4 partial; Q5/Q7 may fill later in workflow)
if [ -f scripts/integration_quality_check.py ]; then
  python3 scripts/integration_quality_check.py --results-dir "$RD" \
    2>>"$RD/logs/integration_quality.log" || echo "⚠️ integration_quality_check soft-failed"
fi

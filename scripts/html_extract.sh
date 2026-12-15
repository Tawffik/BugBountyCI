#!/usr/bin/env bash
# html_extract - fetch the live hosts' pages and take the links out of them.
#
# Why this is a script and not a block inside url_collection.sh: the run of 2026-12-15 reported
# "all 16 host(s) failed to fetch" as a single number, and a single number cannot tell a dead
# server from a TLS failure from a UA block from a scheme we invented. Every later stage depends
# on pages actually being read, so the failure has to say which one it was, and the fetch has to
# be testable without a programme: this takes a list, fetches it, and can be pointed at a local
# server by a test.
#
# Rules:
#   * the scheme comes from the list entry. An entry with no scheme is tried https then http,
#     because guessing https is how a plain-http target reads as "no page";
#   * a loopback target is never given an invented https root: the lab serves plain http;
#   * every entry's curl exit code is counted, so the status line names refused / tls / timeout
#     rather than printing one "failed" for all of them;
#   * an empty body is a fetch that produced nothing, which is not the same as a host that
#     refused the connection.
#
# Usage:
#   html_extract.sh --list live/scan_order.txt --out urls/html_extract.txt \
#                   --status meta/html_extract_status.txt [--ua "..."] [--max-hosts 20]
# Exit: 0 wrote the files (whatever they contain), 2 bad arguments, 3 no list to read.
set -u

LIST=""; OUT=""; STATUS=""; UA="bounty-recon/1.0"; MAX=20
while [ $# -gt 0 ]; do
  case "$1" in
    --list) LIST="${2:-}"; shift 2;;
    --out) OUT="${2:-}"; shift 2;;
    --status) STATUS="${2:-}"; shift 2;;
    --ua) UA="${2:-}"; shift 2;;
    --max-hosts) MAX="${2:-20}"; shift 2;;
    *) echo "html_extract: unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$LIST" ] && [ -n "$OUT" ] && [ -n "$STATUS" ] || { echo "html_extract: --list --out --status are required" >&2; exit 2; }
[ -s "$LIST" ] || { echo "html_extract: no list at $LIST" >&2; exit 3; }

: > "$OUT"
attempted=0; fetched=0; empty=0; refused=0; tls=0; timeout=0; other=0
TMP="$(mktemp)"; head -"$MAX" "$LIST" > "$TMP"

# The apex roots, with the scheme the list itself uses. A loopback list is plain http, and
# inventing https://127.0.0.1/ is a request that cannot succeed.
SCHEME="https"
if grep -qiE '^http://' "$TMP"; then SCHEME="http"; fi
if grep -qiE '^(http|https)://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?/?( |$)' "$TMP"; then SCHEME="http"; fi

while IFS= read -r entry; do
  entry="$(echo "$entry" | tr -d '\r' | xargs)"; [ -z "$entry" ] && continue
  case "$entry" in
    http://*|https://*) page="$entry" ;;
    *) page="https://$entry" ;;
  esac
  case "$page" in */) ;; *) page="$page/" ;; esac
  attempted=$((attempted + 1))
  body="$(curl -sk --max-time 12 -H "User-Agent: $UA" "$page" 2>/dev/null)"; rc=$?
  if [ -z "$body" ] && [ "${page#https://}" != "$page" ]; then
    # https gave nothing: try the same host over http before calling the page unreadable
    alt="http://${page#https://}"
    body="$(curl -sk --max-time 10 -H "User-Agent: $UA" "$alt" 2>/dev/null)"; rc2=$?
    [ -n "$body" ] && rc=0 && page="$alt"
    [ -z "$body" ] && rc="$rc2"
  fi
  if [ -n "$body" ]; then
    fetched=$((fetched + 1))
    printf '%s\n' "$body" | grep -oE 'https?://[^ "'"'"'<>]+' >> "$OUT" 2>/dev/null || true
    printf '%s\n' "$body" | grep -oiE 'src=["'"'"']?/[^ "'"'"'>]+' | sed -E 's/^[Ss][Rr][Cc]=["'"'"']?//' | while IFS= read -r ref; do
      [ -z "$ref" ] && continue
      echo "${page%/}$ref"
    done >> "$OUT" 2>/dev/null || true
  else
    case "$rc" in
      0) empty=$((empty + 1));;
      7) refused=$((refused + 1));;
      35|51|60|77) tls=$((tls + 1));;
      28) timeout=$((timeout + 1));;
      *) other=$((other + 1));;
    esac
  fi
done < "$TMP"
rm -f "$TMP"
sort -u -o "$OUT" "$OUT" 2>/dev/null || true
urls=$(wc -l < "$OUT" 2>/dev/null || echo 0)
printf 'attempted=%s fetched=%s empty=%s refused=%s tls=%s timeout=%s other=%s urls=%s list=%s scheme=%s\n' \
  "$attempted" "$fetched" "$empty" "$refused" "$tls" "$timeout" "$other" "$urls" "$(basename "$LIST")" "$SCHEME" \
  > "$STATUS"
echo "html_extract: attempted=$attempted fetched=$fetched refused=$refused tls=$tls timeout=$timeout urls=$urls"
exit 0

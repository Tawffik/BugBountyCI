#!/usr/bin/env bash
# Shared helpers for BugBountyCI — source from other scripts.
# NETWORK_MODE: direct | direct_then_tor
# USE_TOR: true|false — allows Tor fallback when mode is direct_then_tor

safe_count() {
  local f="$1"
  if [ -f "$f" ]; then
    wc -l < "$f" 2>/dev/null | tr -d ' ' || echo 0
  else
    echo 0
  fi
}

write_phase_status() {
  # write_phase_status <results_dir> <phase> <status> [detail]
  # status: ok | empty | error | skipped_starved | skipped | cancelled | not_configured
  # not_configured: the stage was never invoked because its input was absent (no API
  # key, no token, no tool). Record this rather than `empty`: an absence reported as a
  # zero is indistinguishable from a stage that ran and found nothing.
  local rd="$1" phase="$2" status="$3" detail="${4:-}"
  mkdir -p "$rd/meta/phases"
  local out="$rd/meta/phases/${phase}.json"
  local ts
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)
  printf '{"phase":"%s","status":"%s","detail":%s,"ts":"%s","network_mode":"%s"}\n' \
    "$phase" "$status" \
    "$(printf '%s' "$detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' 2>/dev/null || echo "\"$detail\"")" \
    "$ts" \
    "${NETWORK_MODE:-unknown}" \
    > "$out" 2>/dev/null || {
      # a phase write that fails must say so where the gate can read it
      mkdir -p "$rd/logs" 2>/dev/null || true
      echo "phase ${phase}/write exit $?" >> "$rd/logs/phase_failures.txt" 2>/dev/null || true
    }
}

# Returns 0 if Tor fallback is allowed for this job
tor_fallback_allowed() {
  [ "${USE_TOR:-false}" = "true" ] || return 1
  case "${NETWORK_MODE:-direct_then_tor}" in
    direct) return 1 ;;
    direct_then_tor|tor_then_direct|*) return 0 ;;
  esac
}

write_phase_not_applicable() {
  # write_phase_not_applicable <results_dir> <phase> <the precondition that is absent>
  #
  # The fourth status, and the difference matters. `not_configured` says the stage was
  # meant to run and nothing was wired: a gap somebody can close. `not_applicable` says
  # this run's own subject makes the stage inapplicable - the target serves no manifest,
  # it is not WordPress, there is no outbound callback route - and it must name the
  # precondition that is absent. phase_gate refuses the status without one, so the word
  # cannot be used as a quiet pass; the health report prints every one with its reason.
  local rd="$1" phase="$2" precondition="${3:-}"
  mkdir -p "$rd/meta/phases" "$rd/logs" 2>/dev/null || true
  if [ -z "$precondition" ]; then
    echo "phase ${phase}/not_applicable-with-no-precondition" >> "$rd/logs/phase_failures.txt" 2>/dev/null || true
    return 1
  fi
  python3 -c 'import json,sys,os,datetime
rd,phase,pre,nm=sys.argv[1:5]
p=os.path.join(rd,"meta","phases",phase+".json")
json.dump({"phase":phase,"status":"not_applicable","detail":"precondition absent: "+pre,
           "precondition":pre,
           "ts":datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
           "network_mode":nm},open(p,"w"))' \
    "$rd" "$phase" "$precondition" "${NETWORK_MODE:-unknown}" 2>/dev/null || {
      echo "phase ${phase}/write exit $?" >> "$rd/logs/phase_failures.txt" 2>/dev/null || true
      return 1
    }
  return 0
}

write_phase_not_configured() {
  # write_phase_not_configured <results_dir> <phase> <what was missing>
  write_phase_status "$1" "$2" "not_configured" "never invoked: $3"
}

# --- phase sentinels (added 2026-12-13) -------------------------------------------------
# A step killed at its ceiling never reaches its phase writer, and the empty output it
# leaves looks identical to a tool that ran and found nothing. A sentinel written before
# the work, and a requirement after it, makes "started and never reported" a state the
# gate can read instead of an absence that reads as a clean stage.
#
# THE RULE, and it is the whole of the discipline: the requirement must be the LAST
# NON-BLANK LINE of its run block. Not "near the end", not "after the main command" -
# the last one. Nine of the first thirty-one insertions were wrong, every one of them
# invisibly: six sat inside an if/else, a line continuation or a heredoc and were skipped
# on some paths, and three required an artefact BEFORE the command that writes it, so the
# requirement could never pass and the step was guaranteed to fail. None of that is
# visible in a diff; a reviewer reading the patch sees a plausible line in a plausible
# place.
#
# So the rule is enforced by a check, not by care: scripts/check_phase_witness_placement.py
# reads the workflow and fails when any phase_require is not the last non-blank line of its
# block, or when a step begins a phase and never requires it. Run it before proposing a
# witness and after editing one. It catches the next one somebody writes, which a count of
# witnessed blocks never will.
#
# Two more clauses, both learned the same way. A step that sources the library is not
# enough: a step that EXITS EARLY - the scope gate has ten refusal paths, the scanners
# have skip paths - leaves through a door the closing requirement never covers. Every
# exit after phase_begin must state its reason and require it before it leaves, so the
# refusing path reports instead of vanishing. And a step that calls phase_* without
# sourcing this file is `phase_begin: command not found`, exit 127 - a witness that
# breaks a working step, which is worse than no witness.
#
# Then run the step and confirm the sentinel is gone or the statement is in
# logs/statements.log. A witness that has never fired is a line of YAML.

phase_begin() {
  # phase_begin <results_dir> <phase>
  local rd="$1" phase="$2"
  mkdir -p "$rd/logs" "$rd/meta/phases"
  rm -f "$rd/meta/phases/${phase}.json"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$rd/logs/.started-${phase}"
  # bb_timeout labels its record with these. Set here rather than at each call
  # site, because a call site that forgets the label is a call whose abort is
  # recorded against nobody.
  BB_RD="$rd"
  BB_PHASE="$phase"
}

phase_require() {
  # phase_require <results_dir> <phase> [message]
  local rd="$1" phase="$2" msg="${3:-}"
  local f="$rd/meta/phases/${phase}.json"
  if [ ! -s "$f" ]; then
    echo "phase ${phase} started at $(cat "$rd/logs/.started-${phase}" 2>/dev/null) and never reported${msg:+ ($msg)}" \
      >> "$rd/logs/phase_failures.txt"
    return 1
  fi
  rm -f "$rd/logs/.started-${phase}"
  return 0
}

phase_require_file() {
  # phase_require_file <results_dir> <phase> <artifact-relative-path> [message]
  local rd="$1" phase="$2" artifact="$3" msg="${4:-}"
  if [ ! -s "$rd/$artifact" ]; then
    echo "phase ${phase} started at $(cat "$rd/logs/.started-${phase}" 2>/dev/null) and never wrote ${artifact}${msg:+ ($msg)}" \
      >> "$rd/logs/phase_failures.txt"
    return 1
  fi
  rm -f "$rd/logs/.started-${phase}"
  return 0
}

phase_sweep() {
  # phase_sweep <results_dir>: prints the number of sentinels that never reported
  local rd="$1" n=0
  for f in "$rd"/logs/.started-*; do
    [ -e "$f" ] || continue
    local phase="${f##*/.started-}"
    if [ ! -s "$rd/meta/phases/${phase}.json" ]; then
      echo "phase ${phase} started at $(cat "$f" 2>/dev/null) and never wrote meta/phases/${phase}.json" \
        >> "$rd/logs/phase_failures.txt"
      n=$((n + 1))
    fi
  done
  echo "$n"
}

# A stage whose tool is not installed cannot report a zero. "0 findings" from a scanner
# that was never on the box is indistinguishable from a clean target, and that is how a
# run with nothing installed prints a green, empty funnel. These two helpers write
# not_configured (the status main added for exactly this) before the stage can run, so the
# absence is a state the gate reads instead of a number nobody can check.

require_tools() {
  # require_tools <results_dir> <phase> <tool>...  - every tool must be present
  local rd="$1" phase="$2"; shift 2
  local missing=() t
  for t in "$@"; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
  if [ "${#missing[@]}" -gt 0 ]; then
    write_phase_not_configured "$rd" "$phase" "missing tool(s): ${missing[*]}"
    echo "⚠️ ${phase}: not configured - missing ${missing[*]} (reporting not_configured, not zero)"
    return 1
  fi
  return 0
}

require_any_tool() {
  # require_any_tool <results_dir> <phase> <tool>... - at least one must be present
  local rd="$1" phase="$2"; shift 2
  local t
  for t in "$@"; do
    if command -v "$t" >/dev/null 2>&1; then return 0; fi
  done
  write_phase_not_configured "$rd" "$phase" "none of these tools present: $*"
  echo "⚠️ ${phase}: not configured - none of $* is installed (reporting not_configured, not zero)"
  return 1
}

# The second witness shape: a step whose artefact may legitimately be empty or absent
# states its own result. "0 paths discovered" and "no changes since the last run" are
# facts a step can write; the presence of a file can never carry that distinction.

phase_statement() {
  # phase_statement <results_dir> <phase> <message>
  local rd="$1" phase="$2" msg="${3:-}"
  mkdir -p "$rd/logs"
  printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$phase" "$msg" >> "$rd/logs/statements.log"
}

phase_require_statement() {
  # phase_require_statement <results_dir> <phase> [message]
  local rd="$1" phase="$2" msg="${3:-}"
  if ! grep -q " ${phase} " "$rd/logs/statements.log" 2>/dev/null; then
    echo "phase ${phase} started at $(cat "$rd/logs/.started-${phase}" 2>/dev/null) and never stated a result${msg:+ ($msg)}" \
      >> "$rd/logs/phase_failures.txt"
    return 1
  fi
  rm -f "$rd/logs/.started-${phase}"
  return 0
}


# A tool killed at its own timeout and a tool that ran and found nothing print the same
# green. `timeout` exits 124 when it kills, and `|| true` deletes that difference before
# anyone can read it: on run 49539146847 the cloud-origin stage ran exactly 300 seconds -
# CloudFail's own cap, nothing else - was killed at the wall, and GitHub recorded SUCCESS.
# A reader concludes it found nothing, when it never completed one query.
#
# So every bounded tool call in the workflow goes through bb_timeout. It records the
# outcome first, then behaves exactly like timeout: same stdout, same stderr, same exit
# code, so no call site changes meaning. Three outcomes, and the record says which:
#
#   OK       exited 0
#   FAILED   exited non-zero, and not by being killed
#   ABORTED  killed at the cap - timeout's own exit 124
#
# The record is logs/timeouts.tsv and the Phase Failure Gate counts it and prints the
# ABORTED number, so a green run with four killed tools cannot read as a clean sweep.
# Tolerating a failure still means `|| true`; what changes is that the tolerance no
# longer erases the difference between empty and aborted.
# A stage that reads a collected list can report a number that means nothing. On run
# 49539146847 `urls/all.txt` held 661 URLs when collection counted it and 0 bytes when
# the stages below read it; six stages then ran zero iterations and each printed a clean
# 0 - JS files, LinkFinder, SecretFinder, Cariddi, TruffleHog, Mantra - and a reader
# concludes the target has no JavaScript and no secrets.
#
# So no stage consumes an absent or empty input and reports a result. These two helpers
# are call sites over scripts/input_guard.py, which is the one implementation: it counts
# the input, looks up what the producer recorded for it, and writes a ledger row the
# report's anchor check reads back.
#
#   input_guard  "$RD" js_deep/linkfinder "$RD/js/bodies"   -> 0 to run, 3 to stop
#   stage_result "$RD" js_deep/linkfinder                   -> "0 of 40 JS bodies"
#
# A stage that cannot prove its input was there does not get to print a count.
input_guard() {
  # input_guard <results_dir> <stage> <input-path>... [--output P] [--unit U] [--min N]
  local rd="$1" stage="$2"; shift 2
  local args=()
  while [ "$#" -gt 0 ] && [ "${1#--}" = "$1" ]; do
    args+=(--input "$1"); shift
  done
  python3 scripts/input_guard.py check --results-dir "$rd" --stage "$stage" "${args[@]}" "$@"
}

stage_result() {
  # stage_result <results_dir> <stage> [--output P]
  local rd="$1" stage="$2"; shift 2
  python3 scripts/input_guard.py result --results-dir "$rd" --stage "$stage" "$@"
}

bb_timeout() {
  # bb_timeout <seconds> <command>...
  local secs="$1"; shift
  local rd="${BB_RD:-}" label="${BB_PHASE:-unknown}"
  local start rc dur outcome
  start=$(date +%s)
  timeout "$secs" "$@"
  rc=$?
  dur=$(( $(date +%s) - start ))
  if [ "$rc" -eq 124 ]; then outcome=ABORTED
  elif [ "$rc" -eq 0 ]; then outcome=OK
  else outcome=FAILED
  fi
  if [ -n "$rd" ]; then
    mkdir -p "$rd/logs"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$label" "$secs" "$dur" "$rc" "$outcome" "$(printf '%s ' "$@" | cut -c1-120)" \
      >> "$rd/logs/timeouts.tsv"
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# The programme's user agent, on every request this estate makes.
#
# Until 2026-12-16 the workflow's own env carried a browser UA and the tools below
# sent it - or their own default - to the target, while the programme's terms name a
# literal UA (`required_headers` in scope/authoritative_scope.yaml). A run that goes
# out without it breaks the programme's testing rules, and a ban is permanent, so
# this is a policy matter and not a stealth setting.
#
# The run resolves the value once, at step s_programme_user_agent, from the
# programme's own terms, prints it, and refuses to start without it. Every tool is
# wrapped here - where every step already sources this file - so a call site cannot
# forget it, and a request with no UA fails instead of leaving with a default.
# A call site that passes its own User-Agent is left alone rather than given a
# second header.
ua_required() {
  if [ -z "${SCAN_USER_AGENT:-}" ]; then
    echo "REFUSED: SCAN_USER_AGENT is empty in this step, so no request may go out. The run resolves it from the programme's terms at s_programme_user_agent; a request without it breaks the programme's rules." >&2
    return 1
  fi
}

_ua_has_own() {
  case " $* " in
    *User-Agent*|*user-agent*|*-ua*) return 0 ;;
    *) return 1 ;;
  esac
}

_ua_wrap_h() {
  local tool="$1"; shift
  ua_required || return 1
  if _ua_has_own "$@"; then command "$tool" "$@"; else command "$tool" -H "User-Agent: ${SCAN_USER_AGENT}" "$@"; fi
}

_ua_wrap_flag() {
  local tool="$1" flag="$2"; shift 2
  ua_required || return 1
  if _ua_has_own "$@"; then command "$tool" "$@"; else command "$tool" "$flag" "${SCAN_USER_AGENT}" "$@"; fi
}

httpx()    { _ua_wrap_h httpx "$@"; }
katana()   { _ua_wrap_h katana "$@"; }
ffuf()     { _ua_wrap_h ffuf "$@"; }
crlfuzz()  { _ua_wrap_h crlfuzz "$@"; }
nuclei()   { _ua_wrap_h nuclei "$@"; }
gospider() { _ua_wrap_h gospider "$@"; }
dalfox()   { _ua_wrap_flag dalfox --user-agent "$@"; }
nikto()    { _ua_wrap_flag nikto -useragent "$@"; }
wpscan()   { _ua_wrap_flag wpscan --user-agent "$@"; }

# hakrawler takes its headers as one string, two semi-colons apart.
hakrawler() {
  ua_required || return 1
  if _ua_has_own "$@"; then command hakrawler "$@"; else command hakrawler -h "User-Agent: ${SCAN_USER_AGENT}" "$@"; fi
}

# Not wrapped, and named in the run's UA table every time (scripts/ua_coverage.py):
#   subzy     - no user-agent option in its own --help, so it is skipped rather than
#               sent without the UA;
#   arjun     - header support exists but its flag shape is unverified, and a wrong
#               flag fails the stage rather than the request.

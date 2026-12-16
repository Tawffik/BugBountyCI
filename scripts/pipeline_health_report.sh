#!/usr/bin/env bash
# The pipeline health report, moved out of the workflow on 2026-12-15.
#
# WHY IT IS A FILE: as a `run:` block it was 27,296 characters, and GitHub refuses a workflow whose step
# script exceeds 21,000 - "Invalid workflow file ... Exceeded max expression length 21000" at the step, with
# the run failing before any job was created. Nothing about the report changed in the move: the same lines,
# with the two expressions GitHub used to expand (`env.TIMESTAMP`, `env.TARGET`) read as the environment
# variables they already were.
set -u

# Phase status summary (quality gates / starvation — not tool blame)
RD="results/${TIMESTAMP}"
mkdir -p "$RD"/{subdomains,live,urls,js,graphql,nuclei,cors,files,ai,ai_agent,logs,cloud,waf_bypass,info_disclosure,source_maps,js_deep,targeted,ai_infra,detection,fuzzing,smart-fuzzing,meta/phases,triage,report,.tmp}
. scripts/pipeline_lib.sh 2>/dev/null || true
phase_begin "$RD" pipeline_health
if [ -d "$RD/meta/phases" ]; then
  echo "### Phase status"
  cat "$RD/meta/phases"/*.json 2>/dev/null || true
  echo ""
fi
# Surface port_scan ERROR so empty ports is not read as "no open ports"
if [ -f "$RD/meta/phases/port_scan.json" ]; then
  _ps_status=$(python3 -c "import json;print(json.load(open('$RD/meta/phases/port_scan.json')).get('status',''))" 2>/dev/null || echo "")
  _ps_ports=$(wc -l < "$RD/live/ports.txt" 2>/dev/null | tr -d ' ' || echo 0)
  if [ "$_ps_status" = "ERROR" ] || [ "$_ps_status" = "error" ]; then
    echo "⚠️ **Port scan ERROR** (ports=${_ps_ports}) — empty/zero ports is tool/network failure, NOT evidence the target has no open ports. See logs/naabu_portscan.log"
  elif [ "$_ps_status" = "EMPTY" ] || [ "$_ps_status" = "empty" ]; then
    echo "ℹ️ Port scan EMPTY (clean execution, 0 open ports in scanned set)"
  elif [ "$_ps_status" = "OK" ] || [ "$_ps_status" = "ok" ]; then
    echo "✅ Port scan OK (ports=${_ps_ports})"
  fi
fi
if [ "${SKIP_HEAVY_SCAN:-false}" = "true" ]; then
  echo "⚠️ SKIP_HEAVY_SCAN=true — do not interpret empty nuclei/fuzz as a clean target"
fi

RD="results/${TIMESTAMP}"
mkdir -p "$RD"/{subdomains,live,urls,js,graphql,nuclei,cors,files,ai,ai_agent,logs,cloud,waf_bypass,info_disclosure,source_maps,js_deep,targeted,ai_infra,detection,fuzzing,smart-fuzzing,meta/phases,triage,report,.tmp}
python3 << 'PYEOF'
import json, os, re, sys

rd = "results/" + os.environ.get("TIMESTAMP", "")

def count(path):
    # A missing file is not a zero. Returning 0 for "the stage never
    # wrote anything" is how a run reports a clean funnel for stages
    # that never ran.
    try:
        with open(os.path.join(rd, path)) as f:
            return sum(1 for l in f if l.strip())
    except Exception:
        return None

def live_measured():
    """Live means one thing, and the report publishes that one.

    An httpx answer matched to a host that passed the scope check: the recon stage writes that set to
    `recon/S2-live-<date>.tsv`. Three files in this tree are easily mistaken for it, and on 2026-12-16 the report
    published the first of them as "Live hosts (httpx) 327":

      live/live.txt        327 lines, a URL list that includes bare IP literals (130 distinct hosts on run
                           49649482239) - what httpx returned, not how many hosts answered;
      live/verified.txt    117 lines / 99 distinct hosts, counted before the scope check;
      live/scan_order.txt  the work list handed to the scanners. A work list measures nothing.

    Falls back to distinct hosts in verified.txt only when the recon stage left no record, and the row says so.
    """
    import glob
    files = sorted(glob.glob(os.path.join(rd, "recon", "S2-live-*.tsv")))
    if files:
        try:
            with open(files[-1]) as f:
                rows = [l for l in f if l.strip()]
            return max(len(rows) - 1, 0)   # first line is the header: host, verdict, technique, status, detail
        except Exception:
            return None
    try:
        with open(os.path.join(rd, "live", "verified.txt")) as f:
            hosts = {l.split()[0].split("//")[-1].split("/")[0].split(":")[0] for l in f if l.strip()}
        return len(hosts)
    except Exception:
        return None

def text(path):
    try:
        with open(os.path.join(rd, path)) as f:
            return f.read()
    except Exception:
        return ""

def nuclei_error_rate():
    last = None
    try:
        with open(os.path.join(rd, "logs", "nuclei.log")) as f:
            for line in f:
                line = line.strip()
                if line.startswith("{") and '"requests"' in line:
                    try: last = json.loads(line)
                    except Exception: pass
    except Exception:
        pass
    if not last:
        return None
    req = int(last.get("requests", 0) or 0)
    err = int(last.get("errors", 0) or 0)
    if req == 0:
        return None
    return round(100 * err / req, 1)

counts = {
    "resolved": count("subdomains/resolved.txt"),
    "permutations": count("subdomains/permutations_resolved.txt"),
    "all_subs": count("subdomains/all_subs.txt"),
    "live": live_measured(),
    "live_urls": count("live/live.txt"),
    "urls": count("urls/all.txt"),
    "js_files": count("js/files.txt"),
    "js_discovered": count("js/files_discovered.txt"),
    "idor_candidates": count("js/idor_candidates.txt"),
    "source_maps_found": count("source_maps/found.txt"),
    "nuclei_findings": count("nuclei/findings.jsonl"),
    "amass_raw": count("subdomains/amass.txt"),
    "linkfinder_endpoints": count("js_deep/linkfinder_endpoints.txt"),
    "secretfinder_secrets": count("js_deep/secretfinder_secrets.txt"),
    "cariddi_findings": count("js_deep/cariddi_findings.txt"),
    "trufflehog_findings": count("js_deep/trufflehog_findings.jsonl"),
    "mantra_findings": count("js_deep/mantra_findings.txt"),
    "arjun_params": count("targeted/arjun_params.txt"),
    "dalfox_xss": count("targeted/dalfox_xss.txt"),
    "corsy_findings": count("targeted/corsy_findings.txt"),
    "subzy_takeover": count("targeted/subzy_takeover.txt"),
    "crlfuzz_findings": count("targeted/crlfuzz_findings.txt"),
    "origin_bypass": count("waf_bypass/origin_bypass.txt"),
    "ip_spoof_bypass": count("waf_bypass/ip_spoof_bypass.txt"),
    # BUGFIX: these two files hold real findings from "WAF Bypass Recon &
    # Header Rotation" (confirmed on a real run: a genuine 301 path-bypass
    # hit) but were never wired into this funnel at all - someone who only
    # reads this health report, rather than the raw results files, would
    # have no way to know that finding existed.
    "path_bypass": count("waf_bypass/path_bypass.txt"),
    "waf_fingerprint": count("waf_bypass/waf_fingerprint.txt"),
}
try:
    with open(os.path.join(rd, ".tmp", "raw_subs.txt")) as f:
        counts["raw_candidates"] = sum(1 for l in f if l.strip())
except Exception:
    # A missing enumeration file is not a zero. It used to print a green 0 for the
    # first row of the funnel, on a run where subfinder was not installed at all.
    counts["raw_candidates"] = None

counts["asn_ips"] = count("subdomains/asn_ips.txt")

rows = []
flags = []

# THE VOCABULARY. One module decides what kind of zero a stage produced, so the
# funnel, the step summary and meta/run_states.json cannot disagree about it.
sys.path.insert(0, "scripts")
try:
    import run_states
except Exception as _e:  # pragma: no cover - a broken import must not silence the funnel
    run_states = None
    flags.append(f"🔴 **run_states module missing** ({_e}) - every zero below is "
                 f"unlabelled and must not be read as a result about the target.")
rs = run_states.RunStates(rd) if run_states else None


def state_flag(label, state, cell, reason):
    reason = (reason or "").rstrip()
    if reason.endswith("."):
        reason = reason[:-1]
    tail = f" - {reason}" if reason else ""
    if state == run_states.NOT_CONFIGURED:
        return (f"\u26aa **{label}: {cell}**{tail}. This stage was never configured, so its "
                f"zero is not a fact about the target.")
    if state == run_states.BROKEN:
        return (f"\U0001f534 **{label}: broken**{tail}. It ran with its input present and "
                f"produced nothing - do not read this as a clean result.")
    if state == run_states.EMPTY:
        return f"\u2705 **{label}: empty**{tail}."
    if state == run_states.ABSENT:
        return f"\u26aa **{label}: absent**{tail}."
    return ""


def state_row(label, val, source=False):
    """A row whose stage produced nothing prints its state, never a digit."""
    if rs is None:
        rows.append(("\u26aa", label, "unknown (run_states unavailable)"))
        return "\u26aa"
    state, missing, reason = rs.resolve(label, None if source else val,
                                        absent=(val is None and not source))
    cell = rs.cell_for(label, None if source else val)
    rows.append((run_states.ICON[state], label, cell))
    if state != run_states.OK:
        f = state_flag(label, state, cell, reason)
        if f and f not in flags:
            flags.append(f)
    return run_states.ICON[state]


def row(label, val, prior=None, ratio_warn=None):
    if rs is not None and (val is None or val == 0):
        return state_row(label, val)
    if val is None:
        rows.append(("\u26aa", label, "absent"))
        flags.append(f"\u26aa **{label}: absent** - this stage left no output at all, "
                     f"which is not a zero. Check the step log for this stage.")
        return "\u26aa"
    status = "\u2705"
    if prior is not None and prior > 0 and val == 0:
        status = "\U0001f534"
    elif ratio_warn is not None and prior is not None and prior > 0 and val > 0:
        min_threshold, min_prior_for_check = ratio_warn
        if prior >= min_prior_for_check and (val / prior) < min_threshold:
            status = "\U0001f7e1"
    rows.append((status, label, val))
    return status


row("Raw candidate names (subfinder+assetfinder+crt.sh+brute)", counts["raw_candidates"])
s2 = row("DNS-confirmed subdomains", counts["resolved"], prior=counts["raw_candidates"])
row("Permutation-discovered subdomains", counts["permutations"])
row("Total confirmed subdomains", counts["all_subs"], prior=counts["raw_candidates"])
s5 = row("Live hosts (httpx answer matched to a scope-passing host)", counts["live"], prior=counts["all_subs"])
s5b = row("URLs httpx returned (includes IP literals; not a host count)", counts["live_urls"], prior=counts["live"])
s6 = row("Collected URLs", counts["urls"], prior=counts["live"], ratio_warn=(0.05, 200))
row("JS files analyzed (round 1, crawled)", counts["js_files"])
row("JS files found via recursive discovery (round 2)", counts["js_discovered"])
row("IDOR candidates (numeric-id URLs)", counts["idor_candidates"])
row("Source maps found (from JS URLs)", counts["source_maps_found"])
row("Amass raw candidates (passive)", counts["amass_raw"])
row("LinkFinder endpoints (from JS bodies)", counts["linkfinder_endpoints"])
# Prefer classified counts when normalizer ran (raw lines ≠ API routes)
try:
    import json as _json
    _lfs = _json.load(open(f"{RD}/js_deep/linkfinder_summary.json"))
    row(
        "LinkFinder classified (api/web/static)",
        f"api={_lfs.get('api_routes',0)} web={_lfs.get('web_routes',0)} static={_lfs.get('static_assets',0)}",
    )
except Exception:
    pass
row("SecretFinder secrets (from JS bodies)", counts["secretfinder_secrets"])
row("Cariddi findings (endpoints/secrets/extensions)", counts["cariddi_findings"])
row("TruffleHog findings (JS bodies)", counts["trufflehog_findings"])
try:
    # gitleaks writes a JSON list; `wc -l` would score an empty report and a
    # fifty-finding report the same, so it is counted by entries.
    _gl = json.load(open(os.path.join(rd, "js_deep", "gitleaks_findings.json")))
    row("Gitleaks findings (JS bodies)", len(_gl) if isinstance(_gl, list) else None)
except Exception:
    row("Gitleaks findings (JS bodies)", None)
row("Mantra API-key findings (JS/HTML)", counts["mantra_findings"])
row("Arjun hidden parameters", counts["arjun_params"])
row("Dalfox XSS findings", counts["dalfox_xss"])
row("Corsy CORS findings", counts["corsy_findings"])
row("Subzy takeover findings (2nd opinion)", counts["subzy_takeover"])
row("CRLFuzz findings", counts["crlfuzz_findings"])
row("Nuclei findings", counts["nuclei_findings"])
row("WAF fingerprint hits", counts["waf_fingerprint"])
row("Path-encoding WAF bypass findings", counts["path_bypass"])
row("Direct-origin WAF bypass findings", counts["origin_bypass"])
row("IP-spoofing header bypass findings", counts["ip_spoof_bypass"])

# A phase that never ran is not a zero either: bulk nuclei is deliberately not part of
# Zero Track (VulnRadar owns it), and the row must not score it as clean.
if rs is not None:
    _not_run = [p for p in (rs._phases or {}).values()
                if str(p.get("status") or "").upper() == "NOT_RUN"]
    if _not_run:
        flags.insert(0, "\u26aa **No vulnerability scanner ran in this run**: %s. Every count "
                        "below is recon and detection only - read a zero as 'not "
                        "scanned', never as 'clean'."
                        % ", ".join(sorted(str(p.get("phase") or "?") for p in _not_run)))

# --- THE ANCHOR CHECK: every count carries the count of its own input ----------------
# urls/all.txt held 661 URLs when collection counted it and 0 when the stages below read
# it, and six of them printed a clean 0 over nothing. A stage that reports 0 findings
# over 0 URLs is not a clean stage. Each row that consumes a collected list now shows
# the count of its own input, and a stage that never got one says NOT RUN instead of 0.
anchor_result = None
try:
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.getcwd(), "scripts"))
    import input_guard as _ig
    anchor_result = _ig.anchor(rd)
    _s = anchor_result["summary"]
    flags.append("ℹ️ **Anchor check**: %d consuming stage(s) - %d not_run on an empty input, "
                 "%d empty over a non-empty input, %d with findings, %d unanchored."
                 % (_s["stages"], _s["not_run"], _s["empty"], _s["findings"], _s["unanchored"]))
    for _entry in _ig.STAGE_REGISTRY:
        _a = anchor_result["stages"].get(_entry["stage"])
        _idx = [i for i, r in enumerate(rows) if r[1] == _entry["label"]]
        if not _idx or _a is None:
            continue
        _i = _idx[0]
        # The anchor check's own words, rendered in the run's vocabulary: every cell
        # starts with a state, so a reader never has to learn that NOT RUN and
        # UNANCHORED are two more names for "not a result about the target".
        if _a["status"] == "not_run":
            _msg = _a["message"]
            if _msg.startswith("not_run: "):
                _msg = _msg[len("not_run: "):]
            rows[_i] = ("⚪", _entry["label"], "absent (%s)" % _msg)
            flags.append("⚪ **%s: absent** - %s. It had no input to work on, so a zero "
                         "here is not a clean target." % (_entry["label"], _msg))
        elif _a["status"] == "empty":
            rows[_i] = ("✅", _entry["label"],
                        "empty (0 of %d %s)" % (_a["input_count"], _a["unit"]))
        elif _a["status"] == "findings":
            rows[_i] = ("✅", _entry["label"],
                        "ok (%d of %d %s)" % (_a["output_count"], _a["input_count"], _a["unit"]))
        elif _a["status"] == "input_lost_after_run":
            rows[_i] = ("🔴", _entry["label"],
                        "broken (%d findings, input %s is empty now)"
                        % (_a["output_count"], _a["input"]))
            flags.append("🔴 **%s: broken** - %s" % (_entry["label"], _a["message"]))
        elif _a["status"] == "unanchored":
            # The registry DOES declare this stage's input; what is missing is the record
            # of the stage reading it. Saying "no declared input" sent the operator to
            # look for a missing declaration instead of a stage that never reported.
            rows[_i] = ("⚪", _entry["label"],
                        "absent (no record of reading %s)" % _entry["input"])
            flags.append("⚪ **%s: absent** - %s. The stage declares %s as its input but left "
                         "no record of reading it, so its count cannot be anchored to one."
                         % (_entry["label"], _a["message"], _entry["input"]))
    if rs is not None:
        # The anchor check answers a different question (was this count over an input?)
        # in its own words. Same facts, one vocabulary: no input is absent, nothing
        # found over a real input is empty, an input that vanished is broken.
        _map = {"not_run": run_states.ABSENT, "unanchored": run_states.ABSENT,
                "empty": run_states.EMPTY, "findings": run_states.OK,
                "input_lost_after_run": run_states.BROKEN}
        for _entry in _ig.STAGE_REGISTRY:
            _a = anchor_result["stages"].get(_entry["stage"])
            if not _a or _a["status"] not in _map:
                continue
            rs.set_override(_entry["label"], _map[_a["status"]], _a.get("message") or "")
    try:
        with open(os.path.join(rd, "meta", "anchor_check.json"), "w") as _fh:
            _fh.write(json.dumps(anchor_result, indent=2) + "\n")
    except Exception:
        pass
except Exception as _exc:
    flags.append("🔴 **Anchor check did not run** (%s) - every count below is unanchored, "
                 "so none of them can be read as a result over an input." % _exc)

asn_source = text("meta/asn_source.txt").strip() or "none"
asn_skip = text("meta/asn_skipped_reason.txt").strip()
# A stage with no key never looked, so its zero is not a clean result. The row prints
# not_configured with the name of the missing key, from the same table every other row
# uses - the fact the old UNCONFIGURED cell carried, in the run's one vocabulary.
row(f"ASN/CIDR-derived candidates (source: {asn_source})", counts["asn_ips"])
if asn_skip and counts["asn_ips"]:
    flags.append(f"ℹ️ **ASN/CIDR discovery degraded**: {asn_skip}")

# --- the URL collectors, one row each -------------------------------------------
# These are the zeros a reader could not tell apart on run 49539146847. Each collector
# carries its own state, from meta/url_sources_health.json, which the collection stage
# writes after asking the providers what they actually hold.
for _label in (
    "Passive archive: wayback",
    "Passive archive: wayback JS (CDX)",
    "Passive archive: gau",
    "Passive archive: waymore",
    "Passive archive: otx",
    "Passive archive: urlscan",
    "HTML extraction from live hosts",
):
    state_row(_label, None, source=True)

# --- stages that are not recon but still used to print a number ------------------
state_row("Toolchain (tools this run depends on)", None)
state_row("AI report findings section", None)
state_row("Authenticated surface (AUTH_COOKIE/AUTH_HEADER)", None)
state_row("Passive enrichment keys (waymore)", None)
state_row("Run notification (Discord)", None)

# Two counts of the SAME population can disagree and that is a real defect: names the
# scanner produced, against names DNS confirmed. That comparison stays red.
#
# A count of names against a count of URLs is not a disagreement, and calling it one made
# a red that is guaranteed on any target without DNS: on 2026-12-15 the funnel read
# "resolved.txt is empty while all_subs.txt reports 6 and live.txt 14" as three numbers
# about one fact, when live.txt holds IP:port URLs (hostnames=2 ip_urls=2 promoted by port
# enrichment) and resolved.txt holds DNS names. A red that is always on is a red nobody
# reads, so the two populations are reported side by side and named as different.
if counts["resolved"] == 0 and (counts["all_subs"] or 0) > 0:
    flags.append("🔴 **Subdomain counts disagree**: `subdomains/resolved.txt` is empty "
                 "while `subdomains/all_subs.txt` reports %d. Both count DNS names, so "
                 "this is a real disagreement - do not read either as the surface of "
                 "this target until they agree."
                 % counts["all_subs"])
live_names = text("meta/live_hostname_urls.txt").strip()
if (counts["resolved"] or 0) == 0 and (counts["live"] or 0) > 0:
    flags.append("ℹ️ **%d live URLs, 0 DNS-confirmed names**: these are two populations, "
                 "not two numbers about one fact - `live/live.txt` holds URLs (including "
                 "IP:port entries promoted by port enrichment), `subdomains/resolved.txt` "
                 "holds names DNS answered for. On a target addressed by IP the second is "
                 "expected to be empty, and that is not a stage disagreeing with itself."
                 % (counts["live"] or 0))

# THE FILE THAT WAS COUNTED AND THEN EMPTIED. On 2026-12-15 `urls/all.txt` held 661 URLs
# at collection (its own phase record says so) and 0 when this report ran; the artifact
# shows it at 0 bytes with every per-source file beside it intact. The funnel reported the
# zero truthfully and could not say the file had been emptied, which is the difference
# between "collection found nothing" and "collection's output was lost". Named here.
_collected = None
try:
    import json as _json
    _ph = _json.load(open(os.path.join(rd, "meta", "phases", "url_collection.json")))
    _m = re.search(r"urls=(\d+)", str(_ph.get("detail", "")))
    _collected = int(_m.group(1)) if _m else None
except Exception:
    _collected = None
if (counts["urls"] or 0) == 0:
    _sources = []
    for _name in ("katana.txt", "katana_priority.txt", "wayback.txt", "gau.txt", "priority_high.txt"):
        _p = os.path.join(rd, "urls", _name)
        try:
            if os.path.getsize(_p) > 0:
                _sources.append(_name)
        except OSError:
            pass
    if _sources:
        flags.append("🔴 **urls/all.txt was emptied after collection**: the collection "
                     "stage recorded %s URL(s) and the file holds 0 now, while these "
                     "per-source files beside it are intact: %s. The zero in the funnel "
                     "is real and it is not a collection failure - the merged file lost "
                     "its contents after it was counted. Find the writer before reading "
                     "any URL-stage zero as a finding."
                     % (_collected if _collected is not None else "an unknown number of",
                        ", ".join(_sources)))
if s2 == "🔴":
    flags.append("🔴 **DNS resolution collapse**: candidates existed but none resolved. Historically caused by a dnsx `-l <file>` hang (fixed by switching to stdin piping) - if this fires again, check `logs/dnsx.log` for a NEW cause, don't assume it's the same one.")
if s5 == "🔴":
    flags.append("🔴 **0 live hosts despite confirmed subdomains**: almost certainly the target/WAF blocking this runner's IP, not a real 'no live hosts' result. See `meta/scan_health_warning.txt`.")
if s6 == "🔴":
    flags.append("🔴 **0 URLs despite live hosts**: katana/gau/wayback all produced nothing even though hosts responded - check `logs/*.log` for crawler-specific errors.")
elif s6 == "🟡":
    url_ratio = round((counts["urls"] or 0) / counts["live"], 3) if counts["live"] else 0
    flags.append(f"🟡 **Low URL yield relative to live-host count** ({counts['urls']} URLs / {counts['live']} live hosts = {url_ratio}/host): this usually means wayback/gau/katana/hakrawler/gospider hit their fixed timeouts before covering the full surface on a large target, not that the target genuinely has few URLs - see `scripts/url_collection.sh`'s adaptive timeout scaling and `logs/gau.log`/`logs/wayback.log` for '*killed by timeout*' lines.")

# --- Cloud origin tools: did they actually run, or crash/get skipped? ---
# Historically: CloudFail silently "not installed" after an upstream rewrite
# changed its entry point; CloakQuest3r crashed with EOFError on an
# interactive prompt with no stdin in CI. Both failure modes look
# identical from outside (an empty or near-empty output file) unless we
# actually look at what's in there.
cf = text("cloud/cloudfail.txt"); cq = text("cloud/cloakquest.txt")
if not cf.strip():
    flags.append("⚠️ **CloudFail produced nothing** - either not installed (upstream may have changed its CLI entry point again) or genuinely found no origin IP. Check `logs/cloud.log`.")
if not cq.strip():
    flags.append("⚠️ **CloakQuest3r produced nothing** - either not installed, or its output was filtered out entirely as banner/prompt noise (see the noise-filter in the Cloud Origin Discovery step) rather than a real finding.")

def tail(path, n=5):
    try:
        with open(os.path.join(rd, path)) as f:
            return [l.strip() for l in f if l.strip()][-n:]
    except Exception:
        return []

# --- Which AI provider actually served this run? ---
# Checking attack_plan.json is just a non-empty STRING isn't enough - the
# failure fallback still writes a valid-looking but content-empty stub
# ({"high_value_targets": [], "attack_plan": []}), which would pass a bare
# truthiness check even though every provider actually failed. Use the
# unambiguous marker file instead.
ai_provider = text("meta/ai_provider_used.txt").strip()
if ai_provider and not ai_provider.startswith("NONE"):
    flags.append(f"ℹ️ AI Agent Phase 1 produced a plan via **{ai_provider}** (paid providers failing over to a free one is normal and expected, not itself a bug).")
else:
    # BUGFIX: this used to be tail(...,6). Up to 7 providers can be
    # attempted (Cerebras, Cerebras alt model, Groq, Anthropic,
    # OpenRouter x3), and THREE separate phases append to this same
    # log file - confirmed on a real run: the aggregated error list
    # was missing the very first provider's ("Cerebras", not "(alt
    # model)") own error entirely because later providers/phases had
    # already pushed it out of a 6-line tail. That's exactly the
    # kind of root-cause line someone debugging "why did AI fail"
    # needs to see. 30 lines comfortably covers the realistic worst
    # case without producing an unreadable wall of text.
    errs = tail("logs/ai_providers.log", 30)
    detail = (" Errors seen: " + " | ".join(errs)) if errs else " (no ai_providers.log captured - check the raw Action log for this run.)"
    # AI failure degrades planning phases; it must NOT mark the whole recon funnel
    # BROKEN when DNS/live/URL stages produced data (#142 capital.com:
    # funnel ✅ but overall BROKEN solely due to AI keys/credits).
    flags.append(f"⚠️ **Every configured AI provider failed** - AI-driven phases ran with no plan; recon/observation pipeline may still be valid. Note: GitHub Models was permanently retired on 2026-07-30; configure a working provider secret (e.g. GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY).{detail}")

# --- Are the tools this pipeline depends on actually present right now? ---
# CloudFail's silent-clone-failure history is exactly why this matters - a
# tool can be missing with zero visible error anywhere else in the run.
missing_tools = [t for t in ["nikto", "wpscan", "gowitness", "subfinder", "httpx", "dnsx", "katana", "amass", "cariddi", "gitleaks", "trufflehog", "mantra", "dalfox", "subzy", "crlfuzz"]  # nuclei intentionally excluded: Zero Track NOT_RUN / VulnRadar owns bulk
                  if os.system(f"command -v {t} >/dev/null 2>&1") != 0]
if missing_tools:
    install_errs = tail("logs/tool_install.log", 8)
    detail = (" Install log tail: " + " | ".join(install_errs)) if install_errs else " (no tool_install.log captured)"
    flags.append(f"🔴 **Missing tool(s): {', '.join(missing_tools)}** - any step depending on these silently has nothing to work with.{detail}")

err_rate = nuclei_error_rate()
if err_rate is not None and err_rate > 40:
    flags.append(f"⚠️ **Nuclei error rate is {err_rate}%** - findings from this run are likely incomplete (requests are failing, not necessarily 'no vulnerabilities').")
    # Synthesize phase file if step timed out before writing it (#107)
    try:
        import pathlib
        phases = pathlib.Path(rd) / "meta" / "phases"
        phases.mkdir(parents=True, exist_ok=True)
        nj = phases / "nuclei.json"
        if not nj.exists():
            status = "PARTIAL" if float(err_rate) >= 40 else "OK"
            nj.write_text(__import__("json").dumps({
                "phase": "nuclei",
                "status": status,
                "detail": f"findings={nuclei_findings if 'nuclei_findings' in dir() else 'n/a'}, error_rate={err_rate}, synthesized_after_timeout=true",
            }) + "\n")
    except Exception:
        pass

# Arjun tool crash must not read as clean zero (#108 AttributeError)
try:
    import json as _json
    from pathlib import Path as _P
    aj = _P(rd) / "meta" / "phases" / "arjun.json"
    if aj.exists():
        ad = _json.loads(aj.read_text())
        st = (ad.get("status") or "").upper()
        if st in ("ERROR", "PARTIAL"):
            flags.append(f"⚠️ **Arjun phase={st}** — {ad.get('detail','')}. Do not treat parameter discovery as clean.")
except Exception:
    pass

# Critical phase errors must appear in pipeline_health.md flags (#36/#37)
try:
    import subprocess
    _out = subprocess.check_output(
        ["python3", "scripts/collect_phase_integrity_flags.py", rd],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    for _line in _out.splitlines():
        _line = _line.strip()
        if _line and _line not in flags:
            flags.append(_line)
except Exception:
    pass

# --- Regression vs the last run against this same target ---
# This is the single highest-leverage check here: a metric that was fine
# last time and has now collapsed is a NEW, previously-unseen bug - worth
# surfacing immediately rather than only being noticed whenever someone
# next happens to manually compare two runs' artifacts by hand.
prev_path = os.path.join(rd, "meta", "previous_run_counts.json")
if os.path.exists(prev_path):
    try:
        prev = json.load(open(prev_path))
    except Exception:
        prev = {}
    core_regress = [("subdomains", counts["all_subs"], "Total confirmed subdomains"),
                    ("live_hosts", counts["live"], "Live hosts (scope-checked)"),
                    ("live_urls", counts["live_urls"], "URLs httpx returned"),
                    ("urls", counts["urls"], "Collected URLs")]
    for key, cur_val, label in core_regress:
        prev_val = prev.get(key)
        if prev_val is not None and prev_val >= 3 and cur_val == 0:
            flags.append(f"📉 **REGRESSION**: {label} was {prev_val} on the previous run against this same target and is 0 now. This is very likely a NEW bug introduced since then, not normal run-to-run variance - worth investigating before trusting this run's results.")
    prev_asn = prev.get("asn_ips")
    if prev_asn is not None and prev_asn >= 3 and counts["asn_ips"] == 0:
        flags.append(f"ℹ️ **ASN variance**: ASN/CIDR-derived candidates was {prev_asn} previously and is 0 now (asnmap/Tor flaky; BGPView fallback may still populate). Not treated as pipeline BROKEN.")

verdict = "🟢 HEALTHY"
red_count = sum(1 for f in flags if f.startswith("🔴") or f.startswith("📉"))
warn_count = sum(1 for f in flags if f.startswith("⚠️") or f.startswith("🟡"))
if red_count > 0:
    verdict = "🔴 BROKEN - one or more pipeline stages produced nothing when they should have"
elif warn_count > 0:
    verdict = "🟡 DEGRADED - see flags below, results may be incomplete"

lines = ["# 🏥 Pipeline Health Report", "", f"## Overall: {verdict}", "",
         "This is the funnel of what actually made it through each stage. A 🔴 means",
         "a stage produced nothing despite the previous stage having data - that is a",
         "pipeline/network problem, not evidence the target is clean.", "",
         "| | Stage | Count |", "|---|---|---|"]
for status, label, val in rows:
    lines.append(f"| {status} | {label} | {val} |")
lines.append("")
if flags:
    lines.append("## Flags")
    for f in flags:
        lines.append(f"- {f}")
else:
    lines.append("_No anomalies detected in the funnel._")
if anchor_result:
    try:
        lines += ["", _ig.render_anchor_md(anchor_result)]
    except Exception:
        pass

# --- the summary line ------------------------------------------------------------
# The number a reader needs in order to know whether a clean run is clean: how many
# stages were never configured, how many broke, and how many measured nothing because
# the target has nothing there.
lines.append("")
lines.append("## Run states")
lines.append("")
if rs is not None:
    rs.write()
    lines.append(rs.summary())
else:
    lines.append("🔴 **unavailable**: scripts/run_states.py could not be imported, so no "
                 "zero in this report carries a state.")

report = "\n".join(lines)
os.makedirs(os.path.join(rd, "meta"), exist_ok=True)
with open(os.path.join(rd, "meta", "pipeline_health.md"), "w") as f:
    f.write(report)

# Post directly to the GitHub Actions run summary page - visible immediately,
# no artifact download/unzip/upload round-trip needed to see it.
summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
if summary_path:
    with open(summary_path, "a") as f:
        f.write(report + "\n")

print(report)
PYEOF

python3 scripts/nuclei_track_summary.py --results-dir "results/${TIMESTAMP}" || { rc=$?; echo "phase health-report/nuclei_track_summary exit $rc" >> "$RD/logs/phase_failures.txt"; }
python3 scripts/write_pipeline_exports.py "results/${TIMESTAMP}" || true
# Tips mile: archive sensitive URLs → bounded live probe (before Easy-Wins rollup)
if [ -f scripts/run_archive_sensitive_probe.py ]; then
  # Refresh with higher budget (early pass used 25 after URL collection).
  #
  # This call used to end in `|| true`. The probe needs the scope records, which live
  # outside this repository (BB_SCOPE_DATA); without that path it raises ScopeDataMissing
  # and does no work. `|| true` turned that into a silent skip: the step read success, the
  # stage produced nothing, and nothing named the variable. It is a named not_run now.
  probe_log="results/${TIMESTAMP}/logs/archive_sensitive_probe.log"
  probe_rc=0
  python3 scripts/run_archive_sensitive_probe.py --results-dir "results/${TIMESTAMP}" --budget 40 \
    2>"$probe_log" || probe_rc=$?
  if [ "${probe_rc}" -ne 0 ]; then
    if grep -q 'BB_SCOPE_DATA' "$probe_log" 2>/dev/null; then
      write_phase_status "results/${TIMESTAMP}" "archive_sensitive_probe" "not_run" \
        "BB_SCOPE_DATA is not set: the scope records are not in this checkout, so the probe cannot run" || true
      echo "::warning::archive_sensitive_probe did not run: BB_SCOPE_DATA is not set - the scope records are outside this repository"
    else
      write_phase_status "results/${TIMESTAMP}" "archive_sensitive_probe" "error" \
        "run_archive_sensitive_probe.py exited ${probe_rc}; see logs/archive_sensitive_probe.log" || true
      echo "::warning::archive_sensitive_probe failed with exit ${probe_rc}; see logs/archive_sensitive_probe.log"
    fi
  fi
  if [ -f scripts/build_probe_fuel.py ]; then
    python3 scripts/build_probe_fuel.py --results-dir "results/${TIMESTAMP}" --target "${TARGET}" 2>>"results/${TIMESTAMP}/logs/probe_fuel.log" || true
  fi
fi
# Rebuild Hunter AFTER relationships/endpoints export so RESEARCH_CONTEXT
# (HISTORICAL∩JS, JS∩live endpoint) is present — previous rebuilds run too early.
python3 pipeline/detection/hunter_queue_builder.py --results-dir "results/${TIMESTAMP}" --target "${TARGET}" || true
echo "hunter_queue_post_export_lines=$(wc -l < "results/${TIMESTAMP}/detection/hunter_queue.md" 2>/dev/null || echo 0)"
# RRP + Quality Gate + Delta (aggregation only; scripts no-op soft if thin meta)
if [ -f scripts/run_rrp_triage_bundle.sh ]; then
  bash scripts/run_rrp_triage_bundle.sh "results/${TIMESTAMP}" "${TARGET}" || true
  echo "QUALITY_GATE=$(test -f results/${TIMESTAMP}/triage/QUALITY_GATE.md && echo yes || echo no)"
  echo "GATE_0=$(test -f results/${TIMESTAMP}/triage/GATE_0.md && echo yes || echo no)"
  echo "DELTA=$(test -f results/${TIMESTAMP}/triage/DELTA.md && echo yes || echo no)"
fi
python3 scripts/export_sra_handoff.py --results-dir "results/${TIMESTAMP}" || true
[ -f scripts/validate_pipeline_exports.py ] && python3 scripts/validate_pipeline_exports.py "results/${TIMESTAMP}" || true
# Authoritative health AFTER exports: fix MD Overall + append Step Summary note
# (first health MD/summary is written before write_pipeline_exports — #167 drift)
[ -f scripts/sync_pipeline_health_md.py ] && python3 scripts/sync_pipeline_health_md.py "results/${TIMESTAMP}" || true
# The count of findings is only a measurement beside what ran: name the phases that
# never ran and put them in the artefact, so "0 findings" cannot be printed alone.
python3 - "$RD" <<'PYEOF' >> "$RD/meta/pipeline_health.md"
import glob, json, os, sys
rd = sys.argv[1]
nc = []
for f in sorted(glob.glob(os.path.join(rd, "meta", "phases", "*.json"))):
    try:
        d = json.load(open(f))
    except Exception:
        continue
    if str(d.get("status", "")).lower() == "not_configured":
        nc.append(d.get("phase") or os.path.basename(f)[:-5])
print("")
tooling, config, other = [], [], []
for f in sorted(glob.glob(os.path.join(rd, "meta", "phases", "*.json"))):
    try:
        d = json.load(open(f))
    except Exception:
        continue
    if str(d.get("status", "")).lower() != "not_configured":
        continue
    detail = str(d.get("detail", "")).lower()
    name = d.get("phase") or os.path.basename(f)[:-5]
    if "tool(s)" in detail or "tools present" in detail:
        tooling.append(name)
    elif "token" in detail or "key" in detail or "provider" in detail or "credential" in detail:
        config.append(name)
    else:
        other.append(name)
print("**not_configured by cause: tooling %d**%s **configuration %d**%s **other %d**%s" % (
    len(tooling), (" (" + ", ".join(tooling) + ")") if tooling else "",
    len(config), (" (" + ", ".join(config) + ")") if config else "",
    len(other), (" (" + ", ".join(other) + ")") if other else ""))
PYEOF
phase_require_file "$RD" pipeline_health meta/pipeline_health.md "step ended without producing it"

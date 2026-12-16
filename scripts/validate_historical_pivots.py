#!/usr/bin/env python3
"""
validate_historical_pivots.py — bounded current validation for HISTORICAL_PATH_CURRENT_HOST

Closes the loop:
  HISTORICAL_PATH_CURRENT_HOST
        → bounded GET (no fuzz, no crawl, no auth bypass)
        → evidence / negative evidence
        → info_disclosure/historical_validations.jsonl
        → Hunter Queue intake (via hunter_queue_builder)

HISTORICAL_PATH_CURRENT_HOST means: path seen in archive on a currently-known host,
but path was not in current URL corpus. It is NOT "dead endpoint" and NOT a vulnerability.

Outcomes: CURRENTLY_REACHABLE | CURRENTLY_UNREACHABLE | REDIRECTED |
          BLOCKED_OR_RATE_LIMITED | VALIDATION_ERROR | NOT_RUN
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse, urlunparse
import sys
from pathlib import Path as _P
_ROOT = _P(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import in_scope_url  # noqa: E402
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scope_guard  # noqa: E402


DEFAULT_BUDGET = 40
TIMEOUT_S = 8


def path_key(u: str) -> str:
    try:
        p = urlparse(u)
        path = p.path or "/"
        if path != "/" and path.endswith("/"):
            path = path[:-1]
        return path.lower()
    except Exception:
        return ""



def validation_priority(path: str, url: str = "") -> int:
    """Lower score = validate sooner within budget.

    Prefer research-interesting paths over generic marketing/locale pages.
    Does not change classification or claim vulnerabilities.
    """
    p = (path or "").lower()
    u = (url or "").lower()
    blob = p + " " + u
    score = 50
    high = (
        "/api", "graphql", "swagger", "openapi", "internal", "admin",
        ".env", ".git", "backup", "config", "phpmy", "debug", "actuator",
        "oauth", "token", "secret", "wp-json", "wp-admin", ".json",
        "staging", "/v1/", "/v2/", "/graphql",
    )
    mid = ("login", "auth", "dashboard", "account", "upload", "export", "report")
    low = (
        "/learn/", "/market-updates/", "/analysis/", "/cryptocurrencies/",
        "/forex", "/markets/", "stock-forecast", "/de-de/", "/ar-int/",
        "/en-gb/", "/zh-", "/ru-",
    )
    if any(h in blob for h in high):
        score = 10
    elif any(m in blob for m in mid):
        score = 25
    elif any(l in blob for l in low):
        score = 80
    # Prefer shorter paths slightly (more likely structural)
    if len(p) < 20:
        score -= 5
    if len(p) > 80:
        score += 10
    return score

def host_of(u: str) -> str:
    try:
        return (urlparse(u).hostname or "").lower()
    except Exception:
        return ""


def host_path_key(u: str) -> str:
    """Stable identity: host + normalized path (not path-only).

    Prevents false already_in_current_url_corpus when another host shares
    the same path (e.g. api.example.com/admin vs www.example.com/admin).
    """
    h = host_of(u)
    pk = path_key(u)
    if not h or not pk:
        return ""
    return f"{h}{pk}"


def scheme_for_host(host: str, host_schemes: dict) -> str:
    """Reuse scheme observed on current surface for this host; default https."""
    return host_schemes.get(host) or "https"


def build_validation_url(historical_url: str, current_hosts: set[str], host_schemes: dict | None = None) -> str | None:
    """Build current validation URL on the same host with scheme from current surface."""
    try:
        p = urlparse(historical_url)
        path = p.path or "/"
        query = p.query
        host = (p.hostname or "").lower()
        if host not in current_hosts:
            return None
        scheme = scheme_for_host(host, host_schemes or {})
        netloc = host
        return urlunparse((scheme, netloc, path, "", query, ""))
    except Exception:
        return None


def fingerprint(body: bytes, content_type: str) -> str:
    sample = body[:2048] if body else b""
    h = hashlib.sha256(sample).hexdigest()[:16]
    return f"{content_type}|len={len(body)}|sha={h}"


def probe(url: str, timeout: int = TIMEOUT_S) -> dict:
    """Single GET, no redirect follow chain (urllib default may follow — disable)."""
    ctx = ssl.create_default_context()
    # authorized recon targets may use odd certs; still capture outcome
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(
        url,
        method="GET",
        headers=scope_guard.headers_or_exit(url, {"Accept": "*/*"}),
    )
    # do not follow redirects automatically — use custom opener
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536)
            status = getattr(resp, "status", None) or resp.getcode()
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
            return {
                "status": int(status),
                "content_type": ctype,
                "body_len": len(body),
                "fingerprint": fingerprint(body, ctype),
                "location": resp.headers.get("Location") or "",
                "error": None,
            }
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(65536)
        except Exception:
            pass
        ctype = (e.headers.get("Content-Type") or "").split(";")[0].strip() if e.headers else ""
        loc = e.headers.get("Location") if e.headers else ""
        return {
            "status": int(e.code),
            "content_type": ctype,
            "body_len": len(body),
            "fingerprint": fingerprint(body, ctype),
            "location": loc or "",
            "error": None,
        }
    except Exception as e:
        return {
            "status": 0,
            "content_type": "",
            "body_len": 0,
            "fingerprint": "",
            "location": "",
            "error": type(e).__name__,
        }


def classify_outcome(probe_result: dict) -> str:
    if probe_result.get("error"):
        return "VALIDATION_ERROR"
    status = probe_result.get("status") or 0
    if status in (301, 302, 303, 307, 308):
        return "REDIRECTED"
    if status in (401, 403):
        # auth/policy boundary — not "unreachable", not clean
        return "BLOCKED_OR_RATE_LIMITED"
    if status == 429:
        return "BLOCKED_OR_RATE_LIMITED"
    if status == 404 or status == 410:
        return "CURRENTLY_UNREACHABLE"
    if 200 <= status < 300:
        return "CURRENTLY_REACHABLE"
    if status in (500, 502, 503, 504):
        return "VALIDATION_ERROR"
    if status == 0:
        return "VALIDATION_ERROR"
    # other 4xx
    if 400 <= status < 500:
        return "CURRENTLY_UNREACHABLE"
    return "VALIDATION_ERROR"


def load_current_urls(rd: str) -> set[str]:
    """Return host+path keys present in current corpus (not path-only)."""
    keys = set()
    for rel in ("urls/all.txt", "live/live.txt", "live/verified.txt"):
        p = os.path.join(rd, rel)
        if not os.path.isfile(p):
            continue
        with open(p, "r", errors="ignore") as f:
            for line in f:
                u = line.strip().split()[0] if line.strip() else ""
                if u.startswith("http"):
                    k = host_path_key(u)
                    if k:
                        keys.add(k)
    return keys


def load_current_hosts(rd: str) -> tuple:
    """Return (hosts, preferred_schemes, first_seen_schemes).

    preferred_schemes: https wins when observed for a host.
    first_seen_schemes: first scheme encountered in file order (legacy behavior).

    Prefer-https avoids locking http from live.txt when urls/all later shows
    https — that pattern burned validation budget on scheme-only redirects
    (capital.com #144: 40/40 REDIRECTED http→https).
    """
    hosts = set()
    schemes = {}
    first_seen = {}
    for rel in ("live/live.txt", "live/verified.txt", "urls/all.txt"):
        p = os.path.join(rd, rel)
        if not os.path.isfile(p):
            continue
        with open(p, "r", errors="ignore") as f:
            for line in f:
                u = line.strip().split()[0] if line.strip() else ""
                if not u.startswith("http"):
                    continue
                h = host_of(u)
                if not h:
                    continue
                hosts.add(h)
                try:
                    sch = (urlparse(u).scheme or "https").lower()
                except Exception:
                    sch = "https"
                if h not in first_seen:
                    first_seen[h] = sch
                if h not in schemes:
                    schemes[h] = sch
                elif sch == "https":
                    schemes[h] = "https"
    return hosts, schemes, first_seen


def is_scheme_only_redirect(request_url: str, location: str) -> bool:
    """True when Location differs only by scheme (host/path/query same).

    Default ports 80/443 for http/https are treated as equivalent.
    Non-default ports are not scheme-only unless both sides share the same port.
    """
    if not request_url or not location:
        return False
    try:
        a, b = urlparse(request_url), urlparse(location)
    except Exception:
        return False
    if not a.hostname or not b.hostname:
        return False
    if a.hostname.lower() != b.hostname.lower():
        return False
    if (a.path or "/") != (b.path or "/"):
        return False
    if (a.query or "") != (b.query or ""):
        return False
    if (a.scheme or "").lower() == (b.scheme or "").lower():
        return False

    def eff_port(p):
        if p.port is not None:
            return int(p.port)
        return 443 if (p.scheme or "").lower() == "https" else 80

    pa, pb = eff_port(a), eff_port(b)
    if pa == pb:
        return True
    # http:80 ↔ https:443 is the normal pure scheme upgrade
    if {pa, pb} <= {80, 443}:
        return True
    return False


def verdict_for(outcome):
    """Which validation outcomes are verdicts. Two are; the rest leave the surface unmeasured, which is what it is."""
    outcome = str(outcome or "").upper()
    # `VALIDATED`, not `VALIDAT`: the first version of this matched the prefix, so VALIDATION_ERROR - an error, not
    # a finding - would have been recorded as a positive verdict on the surface, and the memory would have refused
    # to look at it again. A test caught it before it wrote anything.
    if outcome.startswith("VALIDATED"):
        return "positive"
    if outcome == "CURRENTLY_UNREACHABLE":
        return "negative"
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    ap.add_argument("--dry-run", action="store_true", help="classify without HTTP")
    ap.add_argument("--attempt-memory", default="",
                    help="JSONL store to write verdicts into. The validation output is the verdict's source: it is "
                         "the only record that carries a control and a falsifier verdict, so the store records this "
                         "file's identity and hash beside the verdict it produced.")
    args = ap.parse_args()
    rd = args.results_dir
    out_dir = os.path.join(rd, "info_disclosure")
    os.makedirs(out_dir, exist_ok=True)

    pivots_path = os.path.join(out_dir, "historical_pivots.jsonl")
    pivots = []
    if os.path.isfile(pivots_path):
        with open(pivots_path, "r", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    pivots.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    eligible = [p for p in pivots if p.get("classification") == "HISTORICAL_PATH_CURRENT_HOST"]
    # Spend limited budget on higher-signal paths first (stable tie-break by path)
    eligible.sort(
        key=lambda piv: (
            validation_priority(piv.get("path") or path_key(piv.get("url") or ""), piv.get("url") or ""),
            (piv.get("path") or path_key(piv.get("url") or "")),
        )
    )
    current_keys = load_current_urls(rd)
    current_hosts, host_schemes, first_seen_schemes = load_current_hosts(rd)

    results = []
    stats = {
        "eligible": len(eligible),
        "already_known": 0,
        "deduped": 0,
        "validated": 0,
        "not_run": 0,
        "outcomes": {},
        "scheme_only_skipped": 0,  # historical http rebuilt as https (surface has https)
        "validated_substantive": 0,  # actual probes under preferred scheme (not a vuln count)
    }
    seen_validation_urls = set()
    budget_left = max(0, args.budget)

    for piv in eligible:
        hist_url = piv.get("url") or ""
        pk = piv.get("path") or path_key(hist_url)
        hpk = host_path_key(hist_url)
        # already in current corpus on SAME host+path → no duplicate request
        if hpk and hpk in current_keys:
            stats["already_known"] += 1
            results.append({
                "schema": "bugbountyci.historical_validation.v1",
                "source": "historical_pivot",
                "historical_url": hist_url[:300],
                "historical_path": pk[:200],
                "historical_source": piv.get("historical_source"),
                "validation_url": None,
                "outcome": "NOT_RUN",
                "not_run_reason": "already_in_current_url_corpus",
                "status": None,
                "content_type": None,
                "fingerprint": None,
                "location": None,
                "evidence_ladder": "CORRELATED",
                "confidence": "medium",
                "next_pivot": "none_already_current",
                "limitations": "same host+path already present in current corpus; no duplicate validation",
                "provenance": "info_disclosure/historical_pivots.jsonl",
            })
            continue

        vurl = build_validation_url(hist_url, current_hosts, host_schemes)
        if vurl:
            try:
                host = host_of(hist_url)
                val_sch = (urlparse(vurl).scheme or "").lower()
                # Count avoided first-seen-http lock: preferred https while
                # first-seen surface scheme for this host was http.
                if (
                    val_sch == "https"
                    and first_seen_schemes.get(host) == "http"
                ):
                    stats["scheme_only_skipped"] += 1
            except Exception:
                pass
        if vurl and getattr(args, "target", None) and not in_scope_url(vurl, args.target):
            stats["not_run"] += 1
            results.append({
                "schema": "bugbountyci.historical_validation.v1",
                "source": "historical_pivot",
                "historical_url": hist_url[:300],
                "historical_path": pk[:200],
                "validation_url": vurl[:300],
                "outcome": "NOT_RUN",
                "not_run_reason": "out_of_scope",
                "evidence_ladder": "CORRELATED",
                "confidence": "low",
                "next_pivot": "none",
                "limitations": "validation URL failed scope firewall",
                "provenance": "info_disclosure/historical_pivots.jsonl",
            })
            continue

        if not vurl:
            stats["not_run"] += 1
            results.append({
                "schema": "bugbountyci.historical_validation.v1",
                "source": "historical_pivot",
                "historical_url": hist_url[:300],
                "historical_path": pk[:200],
                "validation_url": None,
                "outcome": "NOT_RUN",
                "not_run_reason": "host_not_in_current_hosts",
                "evidence_ladder": "CORRELATED",
                "confidence": "low",
                "next_pivot": "none",
                "limitations": "cannot build in-scope validation URL",
                "provenance": "info_disclosure/historical_pivots.jsonl",
            })
            continue

        if vurl in seen_validation_urls:
            stats["deduped"] += 1
            results.append({
                "schema": "bugbountyci.historical_validation.v1",
                "source": "historical_pivot",
                "historical_url": hist_url[:300],
                "historical_path": pk[:200],
                "validation_url": vurl[:300],
                "outcome": "NOT_RUN",
                "not_run_reason": "duplicate_validation_url",
                "evidence_ladder": "CORRELATED",
                "confidence": "low",
                "next_pivot": "none",
                "limitations": "deduplicated against earlier validation in this run",
                "provenance": "info_disclosure/historical_pivots.jsonl",
            })
            continue
        seen_validation_urls.add(vurl)

        if budget_left <= 0:
            stats["not_run"] += 1
            results.append({
                "schema": "bugbountyci.historical_validation.v1",
                "source": "historical_pivot",
                "historical_url": hist_url[:300],
                "historical_path": pk[:200],
                "validation_url": vurl[:300],
                "outcome": "NOT_RUN",
                "not_run_reason": "budget_exhausted",
                "evidence_ladder": "CORRELATED",
                "confidence": "low",
                "next_pivot": "none",
                "limitations": f"request budget {args.budget} exhausted",
                "provenance": "info_disclosure/historical_pivots.jsonl",
            })
            continue

        if args.dry_run:
            outcome = "NOT_RUN"
            pr = {"status": None, "content_type": None, "fingerprint": None, "location": None, "error": "dry_run"}
            not_run_reason = "dry_run"
            # Still consume budget so dry-run mirrors live selection accounting
            budget_left -= 1
            stats["validated"] += 1  # selected slots (not live HTTP)
        else:
            pr = probe(vurl)
            outcome = classify_outcome(pr)
            not_run_reason = None
            budget_left -= 1
            stats["validated"] += 1
            stats["validated_substantive"] += 1
            time.sleep(0.15)

        stats["outcomes"][outcome] = stats["outcomes"].get(outcome, 0) + 1

        # Hunter-worthy: reachable or interesting redirect — still not a vulnerability
        if outcome == "CURRENTLY_REACHABLE":
            ladder, conf, nxt = "CANDIDATE", "medium", "manual_review_content"
        elif outcome == "REDIRECTED":
            ladder, conf, nxt = "CANDIDATE", "low", "inspect_redirect_destination"
        elif outcome == "BLOCKED_OR_RATE_LIMITED":
            ladder, conf, nxt = "OBSERVED", "low", "none_auth_or_policy_boundary"
        elif outcome == "CURRENTLY_UNREACHABLE":
            ladder, conf, nxt = "OBSERVED", "low", "none_negative_evidence"
        elif outcome == "VALIDATION_ERROR":
            ladder, conf, nxt = "OBSERVED", "low", "none_infra_failure"
        else:
            ladder, conf, nxt = "CORRELATED", "low", "none"

        results.append({
            "schema": "bugbountyci.historical_validation.v1",
            "source": "historical_pivot",
            "historical_url": hist_url[:300],
            "historical_path": pk[:200],
            "historical_source": piv.get("historical_source"),
            "validation_url": vurl[:300],
            "outcome": outcome,
            "not_run_reason": not_run_reason,
            "status": pr.get("status"),
            "content_type": pr.get("content_type"),
            "fingerprint": pr.get("fingerprint"),
            "location": (pr.get("location") or "")[:200],
            "error": pr.get("error"),
            "evidence_ladder": ladder,
            "confidence": conf,
            "next_pivot": nxt,
            "limitations": (
                "current reachability is evidence only — not a vulnerability claim; "
                "historical path was missing from current URL corpus at pivot time"
            ),
            "provenance": "info_disclosure/historical_pivots.jsonl+bounded_get",
        })

    out_path = os.path.join(out_dir, "historical_validations.jsonl")
    with open(out_path, "w") as f:
        for row in results:
            f.write(json.dumps(row) + "\n")

    # The hunt's memory of what it already tried, written from the one artifact that can say what was measured.
    # Only two outcomes are verdicts: a validation that proved something, and a path that answered nothing when
    # asked. Everything else (not run, error, redirect) leaves the surface unmeasured, which is what it is.
    if args.attempt_memory:
        try:
            import sys as _sys
            _sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import attempt_memory as _am
            written = 0
            for row in results:
                verdict = verdict_for(row.get("outcome"))
                if not verdict:
                    continue
                url = row.get("validation_url") or row.get("historical_url") or ""
                if not url:
                    continue
                if _am.set_verdict(args.attempt_memory, url, "historical pivot", verdict, out_path):
                    written += 1
            print("attempt memory: %d verdict(s) written to %s from %s"
                  % (written, args.attempt_memory, os.path.basename(out_path)))
        except Exception as exc:  # a memory that cannot be written must not lose the validation it describes
            print("attempt memory: NOT WRITTEN (%s); the validation above stands and is unaffected" % exc)

    summary = {
        "schema": "bugbountyci.historical_validation_summary.v1",
        "eligible_historical_path_current_host": stats["eligible"],
        "already_known": stats["already_known"],
        "deduped": stats["deduped"],
        "validated": stats["validated"],
        "not_run": stats["not_run"] + sum(1 for r in results if r.get("outcome") == "NOT_RUN"),
        "outcomes": stats["outcomes"],
        "budget": args.budget,
        "scheme_only_skipped": stats["scheme_only_skipped"],
        "validated_substantive": stats["validated_substantive"],
        "note": (
            "HISTORICAL_PATH_CURRENT_HOST is a candidate for validation, not a dead endpoint or vulnerability. "
            "scheme_only_skipped = validation URL uses https while first-seen surface scheme for host was http "
            "(avoids wasting budget on known scheme-only redirects). "
            "validated_substantive = probes actually performed under preferred scheme (not a vulnerability count)."
        ),
    }
    # recount not_run accurately
    summary["not_run"] = sum(1 for r in results if r.get("outcome") == "NOT_RUN")
    with open(os.path.join(out_dir, "historical_validation_summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")

    print(
        f"✅ historical validation: eligible={stats['eligible']} "
        f"validated={stats['validated']} already_known={stats['already_known']} "
        f"deduped={stats['deduped']} outcomes={stats['outcomes']}"
    )


if __name__ == "__main__":
    main()

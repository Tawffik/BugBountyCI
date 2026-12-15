#!/usr/bin/env python3
"""Ask the passive providers themselves whether they hold anything for this target.

Why this exists: `gau` on run 49539146847 ran twice, exited 0, and wrote an empty
file. Nothing in the run could say whether that was the target (no archive holds it),
the tool (gau was fine, the providers were not) or the runner (archive.org throttles
GitHub IPs). Three different facts, one digit, and the reader had to guess.

So when a passive collector comes back empty, this makes one bounded request per
provider and records what came back: the HTTP status, whether the provider holds any
record for the target, and the state that follows. That is the evidence a row needs
to say `empty` (no provider holds anything), `broken` (a provider holds records and
the collector returned none) or `not_configured` (the provider now requires a key).

Nothing here is a finding and nothing here touches the target: every request goes to
the provider's own API, about the target, and each one is capped.

Output: meta/passive_provider_probe.json
  {"providers": {"wayback": {"http": 200, "records": 1, "verdict": "data_exists", ...}}}
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

UA = "Mozilla/5.0 (compatible; BugBountyCI-provider-probe)"

DATA_EXISTS = "data_exists"
NO_RECORDS = "no_records"
NEEDS_KEY = "needs_key"
UNREACHABLE = "unreachable"

# Which environment variable a provider needs when it answers "authentication required".
PROVIDER_KEY_ENV = {
    "otx": "OTX_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
}


def is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _get(url: str, timeout: float) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(200000).decode("utf-8", "replace")
            return {"http": resp.status, "body": body, "error": ""}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(4000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"http": e.code, "body": body, "error": ""}
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        return {"http": 0, "body": "", "error": str(e)}


def _auth_required(rec: Dict[str, Any]) -> bool:
    body = (rec.get("body") or "").lower()
    return rec.get("http") in (401, 403) or "authentication required" in body or "api key" in body


def probe_wayback(target: str, timeout: float) -> Dict[str, Any]:
    q = urllib.parse.urlencode({"url": f"{target}/*", "output": "json", "limit": "2",
                                "fl": "original"})
    rec = _get("https://web.archive.org/cdx/search/cdx?" + q, timeout)
    if rec["error"] or rec["http"] in (0, 503, 502, 504):
        rec["verdict"] = UNREACHABLE
        return rec
    try:
        rows = json.loads(rec["body"])
        n = max(0, len(rows) - 1) if isinstance(rows, list) else 0
    except ValueError:
        n = 0
    rec["records"] = n
    rec["verdict"] = DATA_EXISTS if n else NO_RECORDS
    return rec


def probe_wayback_js(target: str, timeout: float) -> Dict[str, Any]:
    q = urllib.parse.urlencode({"url": f"{target}/*", "output": "json", "limit": "2",
                                "fl": "original",
                                "filter": "mimetype:application/javascript"})
    rec = _get("https://web.archive.org/cdx/search/cdx?" + q, timeout)
    if rec["error"] or rec["http"] in (0, 502, 503, 504):
        rec["verdict"] = UNREACHABLE
        return rec
    try:
        rows = json.loads(rec["body"])
        n = max(0, len(rows) - 1) if isinstance(rows, list) else 0
    except ValueError:
        n = 0
    rec["records"] = n
    rec["verdict"] = DATA_EXISTS if n else NO_RECORDS
    return rec


def probe_otx(target: str, timeout: float) -> Dict[str, Any]:
    kind = "IPv4" if is_ip(target) else "domain"
    url = f"https://otx.alienvault.com/api/v1/indicators/{kind}/{target}/url_list?limit=2"
    rec = _get(url, timeout)
    rec["indicator_type"] = kind
    if _auth_required(rec):
        rec["verdict"] = NEEDS_KEY
        rec["missing"] = [PROVIDER_KEY_ENV["otx"]]
        return rec
    if rec["error"] or rec["http"] == 0:
        rec["verdict"] = UNREACHABLE
        return rec
    try:
        n = len((json.loads(rec["body"]) or {}).get("url_list") or [])
    except ValueError:
        n = 0
    rec["records"] = n
    rec["verdict"] = DATA_EXISTS if n else NO_RECORDS
    return rec


def probe_urlscan(target: str, timeout: float) -> Dict[str, Any]:
    q = urllib.parse.urlencode({"q": f"domain:{target}", "size": "2"})
    rec = _get("https://urlscan.io/api/v1/search/?" + q, timeout)
    if _auth_required(rec):
        rec["verdict"] = NEEDS_KEY
        rec["missing"] = [PROVIDER_KEY_ENV["urlscan"]]
        return rec
    if rec["error"] or rec["http"] == 0:
        rec["verdict"] = UNREACHABLE
        return rec
    try:
        n = len((json.loads(rec["body"]) or {}).get("results") or [])
    except ValueError:
        n = 0
    rec["records"] = n
    rec["verdict"] = DATA_EXISTS if n else NO_RECORDS
    return rec


def probe_commoncrawl(target: str, timeout: float) -> Dict[str, Any]:
    rec = _get("https://index.commoncrawl.org/collinfo.json", timeout)
    if rec["error"] or rec["http"] != 200:
        rec["verdict"] = UNREACHABLE
        return rec
    try:
        index = json.loads(rec["body"])[0]["id"]
    except (ValueError, KeyError, IndexError, TypeError):
        rec["verdict"] = UNREACHABLE
        return rec
    rec["index"] = index
    q = urllib.parse.urlencode({"url": f"{target}/*", "output": "json", "limit": "2"})
    rec2 = _get(f"https://index.commoncrawl.org/{index}-index?" + q, timeout)
    if rec2["error"] or rec2["http"] == 0:
        rec2["verdict"] = UNREACHABLE
        return rec2
    if rec2["http"] >= 500:
        rec2["verdict"] = UNREACHABLE
        return rec2
    if rec2["http"] == 404:
        # Common Crawl answers 404 when the index holds no capture for the URL. That is
        # an answer about the target, not an unreachable provider.
        rec2["records"] = 0
        rec2["verdict"] = NO_RECORDS
        return rec2
    n = sum(1 for line in (rec2.get("body") or "").splitlines() if line.strip().startswith("{"))
    rec2["records"] = n
    rec2["verdict"] = DATA_EXISTS if n else NO_RECORDS
    return rec2


PROBES = {
    "wayback": probe_wayback,
    "wayback_js": probe_wayback_js,
    "commoncrawl": probe_commoncrawl,
    "otx": probe_otx,
    "urlscan": probe_urlscan,
}


def verdict_for_source(
    count: int, providers: Dict[str, Dict[str, Any]], provider_names: List[str]
) -> Dict[str, Any]:
    """Turn provider evidence into the state of one collector.

    The order matters. A provider that holds records while the collector returned
    none is the strongest statement available: the data exists and we did not get it.
    """
    if count > 0:
        return {"state": "ok", "missing": [], "reason": f"count={count}"}
    used = [providers[p] for p in provider_names if p in providers]
    if not used:
        return {"state": "broken", "missing": [],
                "reason": "no provider was reachable to explain the zero"}
    holders = [p for p in provider_names
               if providers.get(p, {}).get("verdict") == DATA_EXISTS]
    if holders:
        n = sum(int(providers[p].get("records") or 0) for p in holders)
        who = " and ".join(holders) if len(holders) < 3 else ", ".join(holders)
        verb = "holds" if len(holders) == 1 else "hold"
        return {"state": "broken", "missing": [],
                "reason": (f"{who} {verb} {n} record(s) for this target and the collector "
                           f"returned none - the collector is not retrieving what the "
                           f"provider returns")}
    keyed = [p for p in provider_names if providers.get(p, {}).get("verdict") == NEEDS_KEY]
    if keyed:
        missing: List[str] = []
        for p in keyed:
            missing.extend(providers[p].get("missing") or [PROVIDER_KEY_ENV.get(p, p)])
        return {"state": "not_configured", "missing": missing,
                "reason": (f"every provider that could answer needs a key this run does "
                           f"not have ({', '.join(missing)})")}
    dead = [p for p in provider_names if providers.get(p, {}).get("verdict") == UNREACHABLE]
    if dead and len(dead) == len(provider_names):
        return {"state": "broken", "missing": [],
                "reason": f"every provider was unreachable from this runner ({', '.join(dead)})"}
    return {"state": "empty", "missing": [],
            "reason": ("the providers answered and hold no record for this target "
                       f"({', '.join(provider_names)})")}


# Which providers a collector actually reads. gau's own provider list is
# wayback,commoncrawl,otx,urlscan (scripts/url_collection.sh), so a zero from gau is
# explained by exactly those four.
SOURCE_PROVIDERS = {
    "wayback": ["wayback"],
    "wayback_js": ["wayback_js"],
    "gau": ["wayback", "commoncrawl", "otx", "urlscan"],
    # virustotal is deliberately not here: waymore runs without it, so a zero from
    # waymore is not explained by that key being absent.
    "waymore": ["wayback", "commoncrawl", "urlscan"],
    "otx": ["otx"],
    "urlscan": ["urlscan"],
}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--sources", required=True,
                    help="comma list of empty collectors to explain, e.g. gau,wayback")
    ap.add_argument("--budget", type=float, default=90.0, help="seconds for the whole probe")
    ap.add_argument("--per-request", type=float, default=15.0)
    args = ap.parse_args(argv)

    started = time.time()
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    wanted: List[str] = []
    for s in sources:
        for p in SOURCE_PROVIDERS.get(s, ["wayback"]):
            if p not in wanted:
                wanted.append(p)

    providers: Dict[str, Dict[str, Any]] = {}
    for name in wanted:
        if time.time() - started > args.budget:
            providers[name] = {"verdict": UNREACHABLE, "http": 0,
                               "error": "probe budget exhausted before this provider"}
            continue
        fn = PROBES.get(name)
        if fn is None:
            # virustotal has no unauthenticated endpoint worth probing; it is a key.
            providers[name] = {"verdict": NEEDS_KEY, "http": 0,
                               "missing": [PROVIDER_KEY_ENV["virustotal"]]}
            continue
        rec = fn(args.target, min(args.per_request, max(5.0, args.budget - (time.time() - started))))
        rec.pop("body", None)
        providers[name] = rec

    out: Dict[str, Any] = {
        "schema": "bugbountyci.passive_provider_probe.v1",
        "target": args.target,
        "target_is_ip": is_ip(args.target),
        "providers": providers,
        "sources": {},
    }
    for s in sources:
        count = 0
        out["sources"][s] = verdict_for_source(count, providers, SOURCE_PROVIDERS.get(s, ["wayback"]))
    out["sources"]["_verdict_note"] = (
        "state is computed by url_collection.sh against the collector's real count; "
        "the entries here are what the providers said when the collector came back empty"
    )

    rd = Path(args.results_dir)
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    path = rd / "meta" / "passive_provider_probe.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"[provider_probe] wrote {path} "
          + " ".join(f"{k}={v.get('verdict')}" for k, v in providers.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

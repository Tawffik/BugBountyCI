#!/usr/bin/env python3
"""Wide-collect → priority filter for Zero Track URL surface.

Does NOT delete urls/all.txt. Writes priority layers so heavy phases can
prefer sensitive paths without treating the entire archive as high.

Outputs under urls/:
  priority_high.txt, priority_query_urls.txt, priority_api.txt
  priority_inventory.txt (non-high remainder sample / bulk)
meta/url_filter_stats.json
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

# Hard cap so probes/archive/fuzz never ingest ~600k "high" rows (#190 regression)
PRIORITY_HIGH_CAP = int(os.environ.get("URL_PRIORITY_HIGH_CAP") or "25000")

RE_EXT = re.compile(
    r"(?i)(\.env(?:\.[a-z0-9]+)?|\.git(?:/|$)|/\.git|\.svn|\.htaccess|\.htpasswd|"
    r"web\.config|appsettings\.json|\.bak|\.old|\.orig|\.swp|\.sql|\.dump|"
    r"\.(?:zip|tar|gz|tgz|7z|rar|log|pem|key|map)(?:\?|$)|"
    r"phpinfo|docker-compose|composer\.json|\.DS_Store)"
)

RE_PATH = re.compile(
    r"(?i)/(?:api(?:/|$)|graphql|gql|swagger|openapi|api-docs|actuator|"
    r"admin(?:istrator)?|dashboard|manage|console|internal|"
    r"login|logout|signin|sign-in|signup|register|auth|oauth2?|authorize|"
    r"callback|sso|saml|oidc|/token(?:/|$)|session|password|reset|forgot|mfa|2fa|"
    r"debug|trace|profiler|phpmyadmin|"
    r"jenkins|gitlab|grafana|kibana|backup|backups|"
    r"webhook|proxy|fetch|"
    r"\.git|config(?:/|$)|settings(?:/|$)|env(?:/|$)|"
    r"metrics(?:/|$)|phpinfo)"
)

SENSITIVE_PARAMS = {
    "id", "user", "user_id", "uid", "account", "order", "file", "path", "url",
    "redirect", "next", "return", "returnurl", "callback", "dest", "target",
    "token", "key", "api_key", "access", "secret", "doc", "document", "download",
    "template", "ref", "ref_id", "continue", "goto",
}

RE_API_HOST_PATH = re.compile(
    r"(?i)(/api(?:/|$)|/graphql|/gql|/swagger|/openapi|/rest/|/v[0-9]+/)"
)
RE_JS = re.compile(r"(?i)\.js(?:\?|#|$)|/\.js\.map|\.js\.map(?:\?|$)")
RE_STATIC_NOISE = re.compile(
    r"(?i)\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|css)(?:\?|$)"
)


def _params_sensitive(query: str) -> bool:
    if not query:
        return False
    try:
        qs = parse_qs(query, keep_blank_values=True)
    except Exception:
        return any(k in query.lower() for k in ("token=", "redirect=", "url=", "file="))
    for k in qs:
        if k.lower() in SENSITIVE_PARAMS:
            return True
    return False


def classify(url: str) -> set[str]:
    """Tags: high, params, api, inventory.

    Unknown non-static paths go to inventory (not high). #190 had ~100% high
    because unknown→high swallowed the entire waymore dump.
    """
    tags: set[str] = set()
    u = url.strip()
    if not u or u.startswith("#"):
        return tags
    try:
        p = urlparse(u)
    except Exception:
        tags.add("inventory")
        return tags
    path = p.path or "/"
    full = u

    if RE_EXT.search(full) or RE_EXT.search(path):
        tags.add("high")
    if RE_PATH.search(path) or RE_PATH.search(full):
        tags.add("high")
    if RE_JS.search(full):
        tags.add("high")
    if _params_sensitive(p.query or ""):
        tags.add("high")
        tags.add("params")
    if RE_API_HOST_PATH.search(path) or RE_API_HOST_PATH.search(full):
        tags.add("high")
        tags.add("api")
    if p.query and "=" in p.query and "params" not in tags:
        tags.add("params")
        # generic query alone is NOT high — only params layer

    if not tags:
        tags.add("inventory")
    elif "high" not in tags and "params" not in tags and "api" not in tags:
        tags.add("inventory")
    return tags


def _score(url: str) -> int:
    """Higher = more interesting for truncation order under HIGH_CAP."""
    s = 0
    u = url.lower()
    if re.search(r"\.env|\.git|backup|\.sql|\.map|phpinfo", u):
        s += 100
    if re.search(r"/api|/graphql|/admin|/login|/oauth", u):
        s += 40
    if any(f"{k}=" in u for k in ("token", "redirect", "file", "url", "key")):
        s += 30
    if u.endswith(".js") or ".js?" in u:
        s += 10
    return s


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: url_priority_filter.py <RESULTS_DIR>", file=sys.stderr)
        return 2
    rd = sys.argv[1]
    urls_dir = os.path.join(rd, "urls")
    meta_dir = os.path.join(rd, "meta")
    os.makedirs(urls_dir, exist_ok=True)
    os.makedirs(meta_dir, exist_ok=True)

    sources = []
    for name in (
        "all.txt",
        "wayback.txt",
        "gau.txt",
        "waymore.txt",
        "katana.txt",
        "html_extract.txt",
        "otx.txt",
        "urlscan.txt",
    ):
        path = os.path.join(urls_dir, name)
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            sources.append(path)

    seen: set[str] = set()
    high: list[str] = []
    params: list[str] = []
    api: list[str] = []
    inventory: list[str] = []
    raw_n = 0

    for sp in sources:
        with open(sp, "r", errors="replace") as f:
            for line in f:
                u = line.strip()
                if not u or u in seen:
                    continue
                seen.add(u)
                raw_n += 1
                tags = classify(u)
                if "high" in tags:
                    high.append(u)
                if "params" in tags:
                    params.append(u)
                if "api" in tags:
                    api.append(u)
                if "high" not in tags:
                    inventory.append(u)

    # Optional juicy boost: only if classify says high (juicy.txt is broad grep — #192 high≈all)
    juicy_p = os.path.join(urls_dir, "juicy.txt")
    if os.path.isfile(juicy_p):
        with open(juicy_p, "r", errors="replace") as f:
            for line in f:
                u = line.strip()
                if not u:
                    continue
                tags = classify(u)
                if "high" not in tags:
                    continue
                if u not in seen:
                    seen.add(u)
                if u not in high:
                    high.append(u)

    high_u = list(dict.fromkeys(high))
    high_before_cap = len(high_u)
    if len(high_u) > PRIORITY_HIGH_CAP:
        high_u = sorted(high_u, key=_score, reverse=True)[:PRIORITY_HIGH_CAP]
    # stable unique params/api
    params = list(dict.fromkeys(params))
    api = list(dict.fromkeys(api))
    inventory = list(dict.fromkeys(inventory))

    def wlines(path: str, rows: list[str]) -> int:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(rows))
            if rows:
                f.write("\n")
        return len(rows)

    n_high = wlines(os.path.join(urls_dir, "priority_high.txt"), high_u)
    n_params = wlines(os.path.join(urls_dir, "priority_query_urls.txt"), params)
    n_api = wlines(os.path.join(urls_dir, "priority_api.txt"), api)
    n_inv = wlines(os.path.join(urls_dir, "priority_inventory.txt"), inventory)

    stats = {
        "schema": "bugbountyci.url_priority_filter.v1",
        "sources_scanned": [os.path.basename(s) for s in sources],
        "unique_urls_scanned": raw_n,
        "priority_high": n_high,
        "priority_high_before_cap": high_before_cap,
        "priority_high_cap": PRIORITY_HIGH_CAP,
        "priority_query_urls": n_params,
        "priority_api": n_api,
        "priority_inventory": n_inv,
        "note": (
            "Wide collect + keep-important filter. "
            "high = disclosure/auth/api/js/maps/sensitive-params only; "
            "unknown non-static → inventory (not high). "
            f"high capped at {PRIORITY_HIGH_CAP} by score. all.txt unchanged."
        ),
    }
    with open(os.path.join(meta_dir, "url_filter_stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)
        f.write("\n")
    print(
        f"✅ url_priority_filter: scanned={raw_n} high={n_high}/{high_before_cap} "
        f"params={n_params} api={n_api} inventory={n_inv}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

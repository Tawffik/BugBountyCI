#!/usr/bin/env python3
"""
target_profile.py — V1

Reads the recon artifacts BugBountyCI already produces (nothing new is
scanned here) and turns them into a single structured picture of the
target: which hosts, which technologies, whether an API/GraphQL/Swagger
surface exists, and basic counts.

Inputs (all optional — missing files just mean "unknown", never a crash):
  <RD>/live/tech.json                 technology fingerprints
  <RD>/live/live.txt                  live hosts
  <RD>/js/swagger.txt                 swagger/OpenAPI hits
  <RD>/js/graphql.txt                 graphql hits
  <RD>/js/admin.txt                   admin panel hits
  <RD>/js_deep/linkfinder_endpoints.txt
  <RD>/urls/all.txt
  <RD>/urls/gf_categorized.txt
  <RD>/targeted/arjun_params.txt

Output:
  <RD>/smart-fuzzing/target_profile.json
"""
import argparse
import json
import os



def _url_host(line: str) -> str | None:
    s = (line or "").strip()
    if not s or s.startswith("#"):
        return None
    if "://" not in s:
        s = "https://" + s
    try:
        from urllib.parse import urlparse
        h = urlparse(s).hostname
    except Exception:
        return None
    return (h or "").lower() if h else None


def _host_in_scope(host: str, target: str) -> bool:
    h = (host or "").lower().strip(".")
    t = (target or "").lower().strip(".")
    if not h or not t:
        return False
    if h.replace(".", "").isdigit():
        return False
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return False
    return h == t or h.endswith("." + t)


def _hosts_from_lines(lines, target: str, cap: int = 80):
    """URL lines → unique in-scope https://host/ (not raw URL dump)."""
    out, seen = [], set()
    for line in lines:
        h = _url_host(line)
        if not h or h in seen:
            continue
        if not _host_in_scope(h, target):
            continue
        seen.add(h)
        out.append(f"https://{h}/")
        if len(out) >= cap:
            break
    return out

def read_lines(path):
    if not path or not os.path.isfile(path):
        return []
    with open(path, "r", errors="ignore") as f:
        return [l.strip() for l in f if l.strip()]


def read_json(path):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", errors="ignore") as f:
            return json.load(f)
    except Exception:
        return None


def read_ndjson(path):
    """httpx's -json output is NDJSON (one JSON object per line, one per
    host) — the same format the pipeline's own jq calls assume elsewhere
    (e.g. the WordPress-detection step's `jq 'select(.tech!=null)...'`).
    A plain json.load() on this file throws on anything but a single
    host's worth of output and gets silently swallowed by a bare
    except, which is exactly why technologies came back empty even once
    -td was fixed in scripts/live_host_probing.sh: this file was never
    being parsed as the multi-line format it actually is."""
    if not path or not os.path.isfile(path):
        return []
    records = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def extract_technologies(tech_json):
    """tech.json's exact shape isn't guaranteed across httpx versions, so
    this stays defensive: walk whatever structure is there and pull out
    anything that looks like a technology name."""
    techs = set()
    if not tech_json:
        return []

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k.lower() in ("tech", "technologies", "technology"):
                    if isinstance(v, list):
                        for t in v:
                            if isinstance(t, str):
                                techs.add(t)
                    elif isinstance(v, str):
                        techs.add(v)
                else:
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(tech_json)
    return sorted(techs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True, help="results/<timestamp> directory")
    ap.add_argument("--target", required=True)
    args = ap.parse_args()

    rd = args.results_dir
    out_dir = os.path.join(rd, "smart-fuzzing")
    os.makedirs(out_dir, exist_ok=True)

    tech_json = read_ndjson(os.path.join(rd, "live", "tech.json"))
    technologies = extract_technologies(tech_json)

    # Hostname-first: unique *in-scope* hosts. Prefer API/login surface (#196 fix).
    hosts = []
    hosts_source = "none"
    for rel, label in (
        ("urls/priority_api.txt", "urls/priority_api"),
        ("urls/login_flows.txt", "urls/login_flows"),
        ("live/hostname_targets.txt", "live/hostname_targets.txt"),
        ("live/live.txt", "live/live.txt"),
    ):
        chunk = read_lines(os.path.join(rd, rel))
        if not chunk:
            continue
        hosts = _hosts_from_lines(chunk, args.target, cap=80)
        if hosts:
            hosts_source = label + "+in_scope_hosts"
            break
    if not hosts:
        # last resort: live lines still scope-filtered
        chunk = read_lines(os.path.join(rd, "live", "live.txt"))
        hosts = _hosts_from_lines(chunk, args.target, cap=80)
        hosts_source = "live/live.txt+in_scope_hosts"
    swagger = read_lines(os.path.join(rd, "js", "swagger.txt"))
    graphql = read_lines(os.path.join(rd, "js", "graphql.txt"))
    admin = read_lines(os.path.join(rd, "js", "admin.txt"))
    js_endpoints = read_lines(os.path.join(rd, "js_deep", "linkfinder_endpoints.txt"))
    urls_all = read_lines(os.path.join(rd, "urls", "all.txt"))
    urls_pri = read_lines(os.path.join(rd, "urls", "priority_high.txt"))
    # Prefer priority paths first for tech/path signals without dropping all.txt
    urls_all = list(dict.fromkeys(urls_pri + urls_all))
    urls_gf = read_lines(os.path.join(rd, "urls", "gf_categorized.txt"))
    params = read_lines(os.path.join(rd, "targeted", "arjun_params.txt"))

    # V2: response behavior summary from response_diffs if present (additive)
    response_behavior = {}
    rd_path = os.path.join(rd, "smart-fuzzing", "response_diffs.json")
    if os.path.isfile(rd_path):
        try:
            with open(rd_path, "r", errors="ignore") as f:
                diffs = json.load(f)
            items = diffs if isinstance(diffs, list) else []
            for it in items:
                if not isinstance(it, dict):
                    continue
                cls = it.get("classification") or "UNKNOWN"
                response_behavior[cls] = response_behavior.get(cls, 0) + 1
        except Exception:
            pass

    # V2: predicted path count if pattern_predictor already ran
    predicted_count = 0
    pred_path = os.path.join(rd, "detection", "predicted_paths.json")
    if os.path.isfile(pred_path):
        try:
            with open(pred_path, "r", errors="ignore") as f:
                pred = json.load(f)
            if isinstance(pred, list):
                predicted_count = len(pred)
            elif isinstance(pred, dict):
                predicted_count = len(pred.get("predictions") or pred.get("paths") or [])
        except Exception:
            pass

    # Simple tech-derived architecture hints (observational, not verified)
    tech_l = [str(x).lower() for x in technologies]
    web_architecture = []
    if any("react" in x or "next" in x or "vue" in x or "angular" in x for x in tech_l):
        web_architecture.append("spa_framework")
    if any("wordpress" in x or "wp" == x for x in tech_l):
        web_architecture.append("wordpress")
    if any("nginx" in x or "cloudflare" in x or "akamai" in x for x in tech_l):
        web_architecture.append("cdn_or_edge")
    if graphql:
        web_architecture.append("graphql")
    if swagger:
        web_architecture.append("openapi")

    profile = {
        "target": args.target,
        "schema": "bugbountyci.smart_fuzzing_target_profile.v2",
        "hosts": hosts,
        "host_count": len(hosts),
        "hosts_source": hosts_source,
        "technologies": technologies,
        "api_present": bool(swagger or graphql or js_endpoints),
        "swagger_present": bool(swagger),
        "graphql_present": bool(graphql),
        "admin_surface_present": bool(admin),
        "js_endpoint_count": len(js_endpoints),
        "url_count": len(set(urls_all) | set(urls_gf)),
        "parameter_count": len(params),
        "predicted_path_count": predicted_count,
        "response_behavior": response_behavior,
        "web_architecture": web_architecture,
        "waf_or_block_hint": bool(response_behavior.get("WAF_BLOCK")),
        "auth_challenge_hint": bool(response_behavior.get("AUTH_REQUIRED")),
        "sources": {
            "tech": "live/tech.json",
            "hosts": "live/hostname_targets.txt|live/live.txt",
            "swagger": "js/swagger.txt",
            "graphql": "js/graphql.txt",
            "admin": "js/admin.txt",
            "js_endpoints": "js_deep/linkfinder_endpoints.txt",
            "urls": ["urls/all.txt", "urls/gf_categorized.txt"],
            "parameters": "targeted/arjun_params.txt",
            "response_diffs": "smart-fuzzing/response_diffs.json",
            "predicted_paths": "detection/predicted_paths.json",
        },
    }

    out_path = os.path.join(out_dir, "target_profile.json")
    with open(out_path, "w") as f:
        json.dump(profile, f, indent=2)

    print(f"✅ target_profile.json written ({len(technologies)} tech, {len(hosts)} hosts, "
          f"api_present={profile['api_present']}) -> {out_path}")


if __name__ == "__main__":
    main()

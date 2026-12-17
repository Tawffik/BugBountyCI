#!/usr/bin/env python3
"""Vulnerable components: a served dependency manifest, matched against OSV.

The one benchmark category that can be a stage rather than a hypothesis. There is no
judgement in it: a package name and a version either match an advisory or they do not, so a
missed finding here is a fact about the run and not an opinion about the target.

What it does, in order:
  1. fetch the manifest paths a product might serve (package.json, composer.json, ...)
  2. parse the dependencies and their versions out of whatever came back
  3. ask OSV once per dependency
  4. write every advisory it finds, and a phase that says what it checked

The distinction this file exists to keep: no manifest found is not "no vulnerable
components". It is "nothing was checked", and it says so with exit 3.

  python3 scripts/vulnerable_components.py --results-dir results/<ts> --target example.com
  python3 scripts/vulnerable_components.py --results-dir /tmp/x --manifest-file pkg.json --offline
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

UA = "bugbountyci-vuln-components/1"
MANIFEST_PATHS = ["/package.json", "/composer.json", "/package-lock.json", "/npm-shrinkwrap.json"]
OSV_URL = "https://api.osv.dev/v1/query"
MAX_DEPS = 120


def fetch(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(400000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return None, ""


def parse_manifest(text):
    """name -> version, from a package.json or package-lock.json shaped document."""
    try:
        d = json.loads(text)
    except Exception:
        return {}
    out = {}
    for key in ("dependencies", "devDependencies"):
        for name, ver in (d.get(key) or {}).items():
            if isinstance(ver, str):
                out[name] = ver.lstrip("^~=v")
    for name, body in (d.get("packages") or {}).items():
        if isinstance(body, dict) and body.get("version") and name:
            out[name.split("node_modules/")[-1]] = body["version"]
    return {k: v for k, v in out.items() if v and v[0].isdigit()}


def query_osv(name, version, url=OSV_URL, timeout=10):
    payload = json.dumps({"package": {"name": name, "ecosystem": "npm"}, "version": version}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read()).get("vulns") or []
    except Exception:
        return None            # None is "could not ask", [] is "asked and clean"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--manifest-file", default="", help="parse this instead of fetching (tests)")
    ap.add_argument("--offline", action="store_true", help="do not call OSV; report what would be asked")
    ap.add_argument("--budget", type=int, default=MAX_DEPS)
    ap.add_argument("--osv-url", default=OSV_URL)
    args = ap.parse_args(argv)

    rd = Path(args.results_dir)
    out = rd / "detection"
    out.mkdir(parents=True, exist_ok=True)
    phases = rd / "meta" / "phases"
    phases.mkdir(parents=True, exist_ok=True)

    manifests = []
    if args.manifest_file:
        manifests.append(("file://" + args.manifest_file,
                          open(args.manifest_file, encoding="utf-8", errors="replace").read()))
    else:
        hosts = []
        live = rd / "live" / "live.txt"
        if live.is_file():
            hosts = [l.strip().rstrip("/") for l in live.read_text().splitlines() if l.strip()][:25]
        for host in hosts:
            for path in MANIFEST_PATHS:
                st, body = fetch(host + path)
                if st == 200 and body.strip().startswith(("{", "[")):
                    manifests.append((host + path, body))

    deps = {}
    for source, body in manifests:
        for name, ver in parse_manifest(body).items():
            deps.setdefault((name, ver), source)
    deps = dict(list(deps.items())[: args.budget])

    if not manifests:
        summary = {"schema": "bugbountyci.vulnerable_components.v1", "checked": None,
                   "unmeasured": ("no dependency manifest served by any live host: looked for "
                                  + ", ".join(MANIFEST_PATHS) + " on up to 25 hosts"),
                   "note": "no manifest is not 'no vulnerable components'"}
        (out / "vulnerable_components_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
        # No manifest served is a fact about the target, not a failure of the
        # environment: there was nothing to test. not_applicable with a named
        # precondition is the vocabulary for that, and the phase gate already
        # reads it as neither a pass nor a failure. not_configured used to carry
        # this, the missing-secret case and the never-reached case at once, which
        # is why a run that was mostly fine failed the gate.
        (phases / "vulnerable_components.json").write_text(json.dumps(
            {"phase": "vulnerable_components", "status": "not_applicable",
             "precondition": summary["unmeasured"],
             "detail": summary["unmeasured"]}) + "\n")
        print(json.dumps(summary))
        return 3

    findings, asked, could_not_ask = [], 0, 0
    with (out / "vulnerable_components.jsonl").open("w", encoding="utf-8") as f:
        for (name, ver), source in deps.items():
            if args.offline:
                vulns = []
            else:
                vulns = query_osv(name, ver, args.osv_url)
            if vulns is None:
                could_not_ask += 1
                continue
            asked += 1
            for v in vulns:
                row = {"package": name, "version": ver, "id": v.get("id"),
                       "aliases": v.get("aliases") or [], "summary": (v.get("summary") or "")[:200],
                       "source": source}
                findings.append(row)
                f.write(json.dumps(row) + "\n")

    summary = {"schema": "bugbountyci.vulnerable_components.v1",
               "manifests": [m[0] for m in manifests],
               "dependencies": len(deps), "asked": asked, "could_not_ask": could_not_ask,
               "vulnerable_packages": len({(x["package"], x["version"]) for x in findings}),
               "advisories": len(findings)}
    (out / "vulnerable_components_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    status = "OK" if could_not_ask == 0 else ("PARTIAL" if asked else "ERROR")
    (phases / "vulnerable_components.json").write_text(json.dumps(
        {"phase": "vulnerable_components", "status": status,
         "detail": "deps=%d asked=%d vulnerable=%d advisories=%d could_not_ask=%d"
                   % (len(deps), asked, summary["vulnerable_packages"], len(findings), could_not_ask)}) + "\n")
    print(json.dumps(summary))
    return 0 if status == "OK" else (4 if status == "ERROR" else 0)


if __name__ == "__main__":
    sys.exit(main())

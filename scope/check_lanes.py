#!/usr/bin/env python3
"""Fail when a lane names a host that scope/authoritative_scope.yaml does not allow.

Offline only: parses files, makes no network calls.

  python3 scope/check_lanes.py --self-check
  python3 scope/check_lanes.py --lane txt:../BugBountyCI/scope.txt \
      --lane txt:../BugBountyCI/targets-bb.txt --lane vulnradar:../VulnRadar/targets
  python3 scope/check_lanes.py --host api.ably.com
  python3 scope/check_lanes.py --rate api.dropbox.com   # JSON: rate_limit_rps, required_headers

Lane formats: txt (one host/pattern per line), vulnradar (dir of *.yaml with `target:`).
Rules match ScopeGuard: excluded beats allowed, no implicit wildcards.
A wildcard in a lane (*.x.com) passes only if that exact pattern is in scope (no widening).
Exit 0 all allowed, 1 violations, 2 bad input.
"""
import argparse, fnmatch, glob, os, re, sys
import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "authoritative_scope.yaml")
PUBLIC = {"com", "net", "org", "io", "co", "dev", "app", "ai", "uk", "co.uk"}


def load(path=DEFAULT, include_offline=False):
    d = yaml.safe_load(open(path, encoding="utf-8"))
    allow, deny = [], []
    for p in d.get("programs", []):
        if not p.get("live") and not include_offline:
            continue
        allow += [e["pattern"].lower() for e in p.get("in_scope", [])]
        deny += [e["pattern"].lower() for e in p.get("excluded", [])]
    # Program-published scope records (source + date required; rules must have been read to allow).
    pub = os.path.join(os.path.dirname(os.path.abspath(path)), "published_scope.yaml")
    if os.path.exists(pub):
        for e in (yaml.safe_load(open(pub, encoding="utf-8")) or {}).get("hosts") or []:
            if not (e.get("host") and e.get("source") and e.get("as_of")):
                continue
            if e.get("in_scope") is False:
                deny.append(e["host"].lower())
            elif e.get("in_scope") is True and e.get("rules_read") is True:
                allow.append(e["host"].lower())
    return allow, deny


def limits_for(host, path=DEFAULT):
    """Rate limit (requests/sec) and required headers of the live program that allows `host`.

    Strictest limit wins when several programs match. Returns None for rps when no
    program published one (runner default applies).
    """
    d = yaml.safe_load(open(path, encoding="utf-8"))
    h = host.strip().lower()
    rps, headers, programs = None, [], []
    for p in d.get("programs", []):
        if not p.get("live"):
            continue
        pats = [e["pattern"].lower() for e in p.get("in_scope", [])]
        deny = [e["pattern"].lower() for e in p.get("excluded", [])]
        if any(fnmatch.fnmatch(h, x) for x in deny):
            continue
        if any(fnmatch.fnmatch(h, x) for x in pats):
            programs.append(p["id"])
            r = p.get("rate_limit_rps")
            if r is not None:
                rps = r if rps is None else min(rps, r)
            headers += p.get("required_headers", [])
    return {"programs": programs, "rate_limit_rps": rps, "required_headers": headers}


def self_check(path=DEFAULT):
    allow, deny = load(path, include_offline=True)
    errs = []
    if not allow:
        errs.append("no in_scope entries (fail closed)")
    for p in allow + deny:
        if p.startswith("*.") and p[2:] in PUBLIC:
            errs.append(f"wildcard over public suffix: {p}")
        if not re.fullmatch(r"[a-z0-9._*-]+", p):
            errs.append(f"malformed pattern: {p!r}")
    return errs


def allowed(entry, allow, deny):
    e = entry.strip().lower().rstrip(".")
    if not e:
        return False
    if e.startswith("*."):
        return e in allow and e not in deny
    if any(fnmatch.fnmatch(e, p) for p in deny):
        return False
    return any(fnmatch.fnmatch(e, p) for p in allow)


def read_lane(spec):
    fmt, _, path = spec.partition(":")
    if fmt == "txt":
        for l in open(path, encoding="utf-8"):
            l = l.split("#", 1)[0].strip()
            if l:
                yield l
    elif fmt == "vulnradar":
        for f in sorted(glob.glob(os.path.join(path, "*.yaml"))):
            t = (yaml.safe_load(open(f, encoding="utf-8")) or {}).get("target")
            if t and t.lower() != "example.com":
                yield str(t)
    else:
        raise SystemExit(f"unknown lane format: {fmt}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", default=DEFAULT)
    ap.add_argument("--lane", action="append", default=[])
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--rate", help="print JSON rate limit and required headers for HOST")
    a = ap.parse_args(argv)
    rc = 0
    if a.self_check:
        errs = self_check(a.scope)
        for e in errs:
            print("SELF-CHECK FAIL:", e)
        rc = 1 if errs else rc
        if not errs:
            print("self-check ok")
    if a.rate:
        import json
        print(json.dumps(limits_for(a.rate, a.scope)))
        return rc
    allow, deny = load(a.scope)
    bad = 0
    for h in a.host:
        if not allowed(h, allow, deny):
            print(f"DENY host {h}"); bad += 1
    for spec in a.lane:
        try:
            for h in read_lane(spec):
                if not allowed(h, allow, deny):
                    print(f"DENY lane {spec}: {h}"); bad += 1
        except (OSError, yaml.YAMLError) as ex:
            print(f"ERROR reading {spec}: {ex}"); return 2
    if bad:
        print(f"{bad} entr{'y' if bad==1 else 'ies'} not in authoritative scope")
        return 1
    return rc


if __name__ == "__main__":
    sys.exit(main())

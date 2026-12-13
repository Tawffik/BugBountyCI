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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scope_paths  # noqa: E402


def default_path() -> str:
    """The authority lives outside the repository; see scope/scope_paths.py."""
    return scope_paths.authority()


DEFAULT = None  # kept for callers that read the name; resolve with default_path()
PUBLIC = {"com", "net", "org", "io", "co", "dev", "app", "ai", "uk", "co.uk"}


def load(path=None, include_offline=False):
    path = path or default_path()
    d = yaml.safe_load(open(path, encoding="utf-8"))
    allow, deny = [], []
    for p in d.get("programs", []):
        if not p.get("live") and not include_offline:
            continue
        allow += [e["pattern"].lower() for e in p.get("in_scope", [])]
        deny += [e["pattern"].lower() for e in p.get("excluded", [])]
    # `published_scope.yaml` is PROVENANCE, not a second authority.
    #
    # Until 2026-12-11 this file could also ALLOW: a row with `in_scope: true` and `rules_read: true` was
    # appended to `allow`. It made the gate weaker than the owner's own record - `--host gitlab.com` exited 0
    # while the authority holds gitlab `not_approved` with no enabled pattern and the owner's rule 56 refuses
    # it outright. A second list inside the gate is the fragmentation the one-authority rule exists to stop,
    # so the allows are gone. Its DENIES stay: a programme's own page saying "out of scope" is restrictive,
    # and nothing is widened by honouring it.
    allow, deny = allow, deny + provenance_denies(path)
    return allow, deny


def _published(path):
    pub = os.path.join(os.path.dirname(os.path.abspath(path)), "published_scope.yaml")
    if not os.path.exists(pub):
        return []
    rows = (yaml.safe_load(open(pub, encoding="utf-8")) or {}).get("hosts") or []
    return [e for e in rows if e.get("host") and e.get("source") and e.get("as_of")]


def provenance_denies(path=None):
    path = path or default_path()
    return [e["host"].lower() for e in _published(path) if e.get("in_scope") is False]


def provenance_allows(path=None):
    path = path or default_path()
    """Hosts a programme's own page calls in scope, that the generated authority does not allow.

    Printed, never honoured. Each one is a question for the owner: either the record is missing a host, or
    the programme is not approved and the host stays closed.
    """
    allow, deny = [], []
    d = yaml.safe_load(open(path, encoding="utf-8"))
    for prog in d.get("programs", []):
        allow += [e["pattern"].lower() for e in prog.get("in_scope", [])]
        deny += [e["pattern"].lower() for e in prog.get("excluded", [])]
    out = []
    for e in _published(path):
        if e.get("in_scope") is not True:
            continue
        h = e["host"].lower()
        if not allowed(h, allow, deny):
            out.append((h, e.get("program", "?")))
    return out


def limits_for(host, path=None):
    path = path or default_path()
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


def self_check(path=None):
    path = path or default_path()
    allow, deny = load(path, include_offline=True)
    errs = []
    if not allow:
        errs.append("no in_scope entries (fail closed)")
    for p in allow + deny:
        if p.startswith("*.") and p[2:] in PUBLIC:
            errs.append(f"wildcard over public suffix: {p}")
        if not re.fullmatch(r"[a-z0-9._*-]+", p):
            errs.append(f"malformed pattern: {p!r}")
    # One authority per concern: `published_scope.yaml` may not widen what the generated authority allows.
    for host, program in provenance_allows(path):
        if allowed(host, allow, deny):
            errs.append(f"provenance widened the authority: {host} ({program}) is allowed only because "
                        f"published_scope.yaml names it")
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
    ap.add_argument("--scope", default=None)
    ap.add_argument("--lane", action="append", default=[])
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--rate", help="print JSON rate limit and required headers for HOST")
    ap.add_argument("--provenance", action="store_true",
                    help="list hosts a programme's page calls in scope that the authority does not allow; "
                         "printed, never honoured")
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
    if a.provenance:
        rows = provenance_allows(a.scope)
        for host, program in rows:
            print(f"PROVENANCE-ONLY {host}  ({program}) - named by published_scope.yaml, not allowed")
        print(f"{len(rows)} host(s) named by provenance and not by the authority")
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

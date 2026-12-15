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
import argparse, fnmatch, glob, json, os, re, sys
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
    errs += authority_provenance_errors(path)
    # One authority per concern: `published_scope.yaml` may not widen what the generated authority allows.
    for host, program in provenance_allows(path):
        if allowed(host, allow, deny):
            errs.append(f"provenance widened the authority: {host} ({program}) is allowed only because "
                        f"published_scope.yaml names it")
    return errs


def authority_provenance_errors(path=None):
    """The authority has to say which records it was built from.

    `scope-data/README.md`: "A build that says `unrecorded` was made without one and is not the copy
    that belongs here." Nothing refused such a file until 2026-12-15, and this gate decides live
    traffic with it: a build nobody can trace to a records commit cannot be checked against the
    records it claims to summarise.
    """
    path = path or default_path()
    try:
        with open(path, encoding="utf-8") as f:
            meta = (yaml.safe_load(f) or {}).get("generated") or {}
    except (OSError, yaml.YAMLError):
        return ["authority could not be read for its provenance"]
    if not isinstance(meta, dict):
        meta = {}
    ref = str(meta.get("records_ref") or "")
    if not ref or ref == "unrecorded":
        return ["authority generated.records_ref is %r: a build without a records ref is not the copy "
                "that belongs here (scope-data/README.md)" % (ref or "absent")]
    return []


def allowed(entry, allow, deny):
    e = entry.strip().lower().rstrip(".")
    if not e:
        return False
    if e.startswith("*."):
        return e in allow and e not in deny
    if any(fnmatch.fnmatch(e, p) for p in deny):
        return False
    return any(fnmatch.fnmatch(e, p) for p in allow)


_PROGRAMS_CACHE = {}


def _programs(path):
    """The authority's programs, parsed once per (path, mtime): a lane checks hundreds of hosts."""
    try:
        key = (path, os.path.getmtime(path))
    except OSError:
        return []
    if key not in _PROGRAMS_CACHE:
        try:
            _PROGRAMS_CACHE[key] = yaml.safe_load(open(path, encoding="utf-8")).get("programs") or []
        except (OSError, yaml.YAMLError):
            _PROGRAMS_CACHE[key] = []
    return _PROGRAMS_CACHE[key]


def explain(host, allow, deny, path=DEFAULT):
    """Why a host is refused, and the hosts that would pass.

    "not in authoritative_scope.yaml" is true and it is useless to the next lane: a wildcard does
    not cover its own apex, a subdomain is not covered by an apex, and a programme the authority
    carries may simply not be approved. Each has a different next step, so the refusal names which
    one it is, the pattern responsible, and the hosts the programme's own record already names that
    would pass. Nothing here widens: it says which door is open, it does not open one.
    """
    path = path or default_path()
    e = host.strip().lower().rstrip(".")
    out = {"host": e, "kind": None, "reason": "", "pattern": None, "programme": None, "would_pass": []}
    if not e:
        out.update(kind="empty", reason="empty host")
        return out
    if allowed(e, allow, deny):
        out.update(kind="allowed", reason="allowed by the authority")
        return out
    for p in deny:
        if fnmatch.fnmatch(e, p):
            out.update(kind="excluded", pattern=p,
                       reason=f"named by the programme's own deny list ({p}), which beats the allow list")
            return out
    programs = _programs(path)
    labels = e.split(".")
    parents = [".".join(labels[i:]) for i in range(1, len(labels))]
    if e in [p[2:] for p in allow if p.startswith("*.")]:
        w = "*." + e
        owners = [p for p in programs if p.get("live")
                  and any(x["pattern"].lower() == w for x in p.get("in_scope", []))]
        cands = sorted({h.lower() for p in owners for h in (p.get("record_hosts") or [])
                        if h.lower() != e and fnmatch.fnmatch(h.lower(), w) and allowed(h.lower(), allow, deny)})
        out.update(kind="wildcard-apex", pattern=w, programme=(owners[0]["id"] if owners else None),
                   reason=(f"the enabled pattern is the wildcard {w}, and a wildcard does not cover its own "
                           f"apex {e} (no implicit wildcards)"),
                   would_pass=cands)
        if not cands:
            missing = [p for p in owners if p.get("records_missing")]
            if missing:
                out["reason"] += ("; the programme's record is missing (records_missing: "
                                  + ", ".join(missing[0]["records_missing"])
                                  + "), so the gate can name no host to start from - read the record before probing")
            else:
                out["reason"] += ("; the record names no host that passes, so read the record before picking a "
                                  f"subdomain - any subdomain of {e} matches the wildcard")
        return out
    for par in parents:
        if par in allow:
            out.update(kind="apex-only", pattern=par,
                       reason=(f"only the apex {par} is enabled; the subdomain {e} is not covered, because no "
                               f"wildcard is implicit"),
                       would_pass=[par])
            return out
    for p in programs:
        hosts = [h.lower() for h in (p.get("record_hosts") or [])]
        if any(h == e or (h.startswith("*.") and fnmatch.fnmatch(e, h)) for h in hosts):
            out.update(kind="not-approved", programme=p["id"],
                       reason=(f"programme {p['id']} is in the authority as live: {bool(p.get('live'))} with "
                               f"{len(p.get('in_scope') or [])} pattern(s) enabled; the record is not an approval"),
                       would_pass=sorted({h for h in hosts
                                          if any(fnmatch.fnmatch(h, x["pattern"].lower())
                                                 for x in (p.get("in_scope") or []))
                                          and allowed(h, allow, deny)}))
            return out
    out.update(kind="uncovered", reason="no programme in the authority names this host or a parent of it")
    return out


def describe(host, allow, deny, path=DEFAULT):
    """One line a lane can act on: the kind of refusal, and the hosts that would pass."""
    x = explain(host, allow, deny, path)
    line = x["reason"]
    if x["would_pass"]:
        line += "; hosts that would pass: " + ", ".join(x["would_pass"])
    return line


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
    ap.add_argument("--explain", action="append", default=[],
                    help="JSON: why HOST is refused, the pattern responsible, and the hosts that would pass")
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
        print(json.dumps(limits_for(a.rate, a.scope)))
        return rc
    if a.provenance:
        rows = provenance_allows(a.scope)
        for host, program in rows:
            print(f"PROVENANCE-ONLY {host}  ({program}) - named by published_scope.yaml, not allowed")
        print(f"{len(rows)} host(s) named by provenance and not by the authority")
        return rc
    allow, deny = load(a.scope)
    for h in a.explain:
        print(json.dumps(explain(h, allow, deny, a.scope)))
    bad = 0
    for h in a.host:
        if not allowed(h, allow, deny):
            print(f"DENY host {h}: {describe(h, allow, deny, a.scope)}"); bad += 1
    for spec in a.lane:
        try:
            for h in read_lane(spec):
                if not allowed(h, allow, deny):
                    print(f"DENY lane {spec}: {h}: {describe(h, allow, deny, a.scope)}"); bad += 1
        except (OSError, yaml.YAMLError) as ex:
            print(f"ERROR reading {spec}: {ex}"); return 2
    if bad:
        print(f"{bad} entr{'y' if bad==1 else 'ies'} not in authoritative scope")
        return 1
    return rc


if __name__ == "__main__":
    sys.exit(main())

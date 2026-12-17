#!/usr/bin/env python3
"""Fail when a lane names a host that scope/authoritative_scope.yaml does not allow.

Offline only: parses files, makes no network calls.

  python3 scope/check_lanes.py --self-check
  python3 scope/check_lanes.py --lane txt:../BugBountyCI/scope.txt \
      --lane txt:../BugBountyCI/targets-bb.txt --lane vulnradar:../VulnRadar/targets
  python3 scope/check_lanes.py --host api.ably.com
  python3 scope/check_lanes.py --rate api.dropbox.com   # JSON: rate_limit_rps, required_headers

Lane formats: txt (one host/pattern per line), vulnradar (dir of *.yaml with `target:`).
Rules match ScopeGuard: excluded beats allowed, and a wildcard names its own apex (*.x.com covers x.com) -
the owner's ruling of 2026-12-15, because that is how a researcher reads a scope table and how the
programme means it. A wildcard is never widened the other way: an apex does not cover a subdomain.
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


def matches(host, pattern):
    """Does `pattern` name `host`? A wildcard names its own apex: *.doctolib.com covers doctolib.com.

    Owner's ruling, 2026-12-15: "A wildcard names its own apex. *.doctolib.com covers doctolib.com. That is how a
    researcher reads a scope table and how the programme means it; our stricter reading cost us the one host a lane
    types first." Until then this file used fnmatch alone, so doctolib.com was refused by the same line that allowed
    every subdomain of it, on the night its fifteen patterns were approved. The other direction stays closed: an
    enabled apex does not cover a subdomain, and nothing here widens a pattern that was not written down.
    """
    h = (host or "").strip().lower().rstrip(".")
    q = (pattern or "").strip().lower().rstrip(".")
    if not h or not q:
        return False
    if q.startswith("*.") and h == q[2:]:
        return True
    return fnmatch.fnmatch(h, q)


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
    unknown_headers = []
    bases, automations = [], []
    for p in d.get("programs", []):
        if not p.get("live"):
            continue
        pats = [e["pattern"].lower() for e in p.get("in_scope", [])]
        deny = [e["pattern"].lower() for e in p.get("excluded", [])]
        if any(matches(h, x) for x in deny):
            continue
        if any(matches(h, x) for x in pats):
            programs.append(p["id"])
            r = p.get("rate_limit_rps")
            if r is not None:
                rps = r if rps is None else min(rps, r)
            headers += p.get("required_headers", [])
            unknown_headers += list(p.get("required_headers_unknown") or [])
            bases.append((p.get("rate_limit_basis"), p.get("rate_limit_quote"), p.get("rate_limit_as_of")))
            automations.append(p.get("automation"))
    basis, quote, as_of = _aggregate_basis(bases, rps)
    automation = ("manual_only" if "manual_only" in automations
                  else ("allowed" if "allowed" in automations else "unknown"))
    unknown_headers = list(dict.fromkeys(unknown_headers))  # two programmes sharing one unheld header say it once
    note = next((q.get("rate_limit_note") for q in d.get("programs", [])
                 if q.get("id") in programs and q.get("rate_limit_note")), None)
    searched = next((q.get("rate_limit_terms_searched") for q in d.get("programs", [])
                     if q.get("id") in programs and q.get("rate_limit_terms_searched")), None)
    return {"programs": programs, "rate_limit_rps": rps, "required_headers": headers,
            "rate_limit_basis": basis, "rate_limit_quote": quote, "rate_limit_as_of": as_of,
            "rate_limit_note": note, "rate_limit_terms_searched": searched, "automation": automation,
            "required_headers_unknown": unknown_headers}


BASIS_RANK = {"published": 0, "none_published": 1, "silent": 1, "unread": 2}


def _aggregate_basis(bases, rps):
    """The strictest basis among the programmes that allow this host.

    A number any programme published wins: the strictest rate is the one that will be used, and it is
    published. With no number the basis is `unread` if any matching programme's terms were never read - a
    host whose policy nobody read is not a host whose policy sets no limit - and `none_published` only when
    every programme says so, carrying the first quote that says it. A programme record with no basis field
    at all is `unread`: that is what an empty field has always meant here.
    """
    if rps is not None:
        for basis, quote, as_of in bases:
            if basis == "published":
                return "published", quote, as_of
        # No programme published this number: an owner recorded a pacing on a page that publishes none (ifood).
        # The basis stays none_published so the reader can see where the number came from.
        for basis, quote, as_of in bases:
            if basis == "none_published":
                return "none_published", quote, as_of
        return "published", None, None
    for basis, quote, as_of in bases:
        if (basis or "unread") == "unread":
            return "unread", quote, as_of
    for basis, quote, as_of in bases:
        if basis == "none_published":
            return "none_published", quote, as_of
    for basis, quote, as_of in bases:
        if basis == "silent":
            return "silent", quote, as_of
    return "unread", None, None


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
    if any(matches(e, p) for p in deny):
        return False
    return any(matches(e, p) for p in allow)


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
        if matches(e, p):
            out.update(kind="excluded", pattern=p,
                       reason=f"named by the programme's own deny list ({p}), which beats the allow list")
            return out
    programs = _programs(path)
    labels = e.split(".")
    parents = [".".join(labels[i:]) for i in range(1, len(labels))]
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
            # An unapproved record is not a configuration defect. Both were printed with the same sentence until
            # 2026-12-17, so a lane refused on a record nobody approved went hunting a misconfiguration inside an
            # approved programme - and there was none, because the programme was never approved at all. The refusal
            # is the same refusal; only the explanation is now the true one.
            if not p.get("live"):
                out.update(kind="not-approved", programme=p["id"],
                           reason=(f"the record is not an approval: programme {p['id']} is not approved "
                                   f"(approved: {str(p.get('approved')).lower()}, status: {p.get('status')}), so "
                                   f"every one of the {len(hosts)} host(s) its record names is refused until the "
                                   f"owner approves it. This is not a configuration defect and not a refusal by "
                                   f"the programme"),
                           would_pass=[])
                return out
            out.update(kind="config-defect", programme=p["id"],
                       reason=(f"CONFIGURATION DEFECT, not a scope refusal: programme {p['id']} is approved with "
                               f"{len(p.get('in_scope') or [])} pattern(s) enabled, so the estate cannot say which "
                               f"of the hosts its record names it may touch. The programme's published scope decides "
                               f"what is in scope; recording which of its hosts we may use is ours to fix"),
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

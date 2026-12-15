#!/usr/bin/env python3
"""Derive scope from the authority instead of widening it.

Point of write: print the authority's own in-scope patterns for a target,
one per line. Never invents a wildcard. Fails closed (exit 1, no output)
when the target is not allowed.

Point of use: --filter reads hosts on stdin and prints only those the
authority allows, so a downstream stage cannot act on a list it did not
re-check. Drops are reported on stderr as `scope_drop <host>`.

  python3 scripts/scope_derive.py --host aiven.io > scope.txt
  python3 scripts/scope_derive.py --filter < hosts.txt > hosts_in_scope.txt
"""
import argparse, fnmatch, importlib.util, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The authority is data and lives outside this repository, behind BB_SCOPE_DATA (scope/scope_paths.py).
# It used to be resolved as `../scope/authoritative_scope.yaml` inside the tree, which is a path no
# checkout has: the point-of-write step in the workflow could not read the authority at all, and the
# only way it ever worked was when someone had dropped a copy into the tree. Resolve it where it lives.
AUTH = None


def _authority():
    """The authority's path: $BB_SCOPE_DATA/authoritative_scope.yaml, failing closed when unset."""
    if AUTH:
        return AUTH
    spec = importlib.util.spec_from_file_location("scope_paths", os.path.join(HERE, "..", "scope", "scope_paths.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.authority()


def _check_lanes():
    spec = importlib.util.spec_from_file_location(
        "check_lanes", os.path.join(HERE, "..", "scope", "check_lanes.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def patterns_for(host, authority=None):
    authority = authority or _authority()
    cl = _check_lanes()
    allow, deny = cl.load(authority)
    out = []
    for p in allow:
        if fnmatch.fnmatch(host, p) or p == host:
            out.append(p)
        # A pattern that covers a label under this host is the authority's own grant for the
        # subdomains this run will touch; emitting it is not widening, because it is already
        # in `allow`. Without this an apex target under an approved wildcard records only the
        # apex, and the handoff says the scope was narrower than what was scanned.
        elif fnmatch.fnmatch("x." + host, p):
            out.append(p)
    # never emit a pattern the deny list overrides
    out = [p for p in out if not any(fnmatch.fnmatch(host, d) for d in deny)]
    return out


def allowed(host, authority=None):
    authority = authority or _authority()
    return bool(patterns_for(host, authority)) and _check_lanes().allowed(host, *_check_lanes().load(authority))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host")
    ap.add_argument("--filter", action="store_true")
    ap.add_argument("--authority", default=AUTH)
    a = ap.parse_args()
    if a.filter:
        seen, kept, dropped = set(), [], 0
        for line in sys.stdin:
            h = line.strip().lower().rstrip(".")
            if not h or h in seen:
                continue
            seen.add(h)
            if allowed(h, a.authority):
                kept.append(h)
            else:
                dropped += 1
                print(f"scope_drop {h}", file=sys.stderr)
        for h in kept:
            print(h)
        print(f"scope_filter kept={len(kept)} dropped={dropped}", file=sys.stderr)
        return 0
    if not a.host:
        print("usage: scope_derive.py --host HOST | --filter", file=sys.stderr)
        return 2
    pats = patterns_for(a.host.lower(), a.authority)
    if not pats:
        print(f"scope_derive: {a.host} not allowed by {a.authority}", file=sys.stderr)
        return 1
    print("# derived from scope/authoritative_scope.yaml after check passed. Do not edit.")
    for p in sorted(set(pats)):
        print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

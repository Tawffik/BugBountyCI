#!/usr/bin/env python3
"""Pick the one host a programme-level dispatch hunts, by a rule that is written down.

The chooser picks a programme and the hunter scans a host, and until 2026-12-17 the chooser handed the
programme id to the hunter as `target`. The hunter refused it in seventeen seconds - `Target is not a valid
domain name: 'ifood'` - which was correct: a programme id is not a domain, and every stage downstream
(`scope_derive.py --host`, the scanners, the snapshot cache key) takes a host.

This is the resolution, and it is a rule rather than "the first row in the file", because with sixteen
patterns and one host per run the order decides what gets hunted first: first-in-file is an accident that
moves when the authority is rebuilt, and a written rule means today's run and tomorrow's start in the same
place.

The rule, in order:

  1. the apex - the concrete host that every other concrete host in the programme's list is equal to or a
     subdomain of;
  2. `www.` of the list;
  3. the fewest labels, then alphabetical, so the same list always yields the same host.

A wildcard pattern is never the answer: `*.example.com` is not a host a scanner can open. A list with no
concrete host at all refuses rather than inventing one.
"""
from __future__ import annotations

import argparse
import sys
import yaml


def patterns(entry: dict) -> list[str]:
    """The entry's in-scope patterns, lowercased, whichever shape the authority writes them in."""
    out = []
    for item in entry.get("in_scope") or []:
        p = item.get("pattern") if isinstance(item, dict) else item
        if isinstance(p, str) and p.strip():
            out.append(p.strip().lower())
    return out


def pick(hosts: list[str]) -> tuple[str | None, str]:
    """(host, rule). `host` is None when the list carries nothing a scanner can open."""
    concrete = sorted({h for h in hosts if h and "*" not in h})
    if not concrete:
        return None, "no concrete host: every pattern in the list is a wildcard"
    apexes = sorted({h for h in concrete if all(o == h or o.endswith("." + h) for o in concrete)},
                    key=lambda h: (h.count("."), h))
    if apexes:
        return apexes[0], "apex (every other concrete host is it or a subdomain of it)"
    wwws = sorted({h for h in concrete if h.split(".", 1)[0] == "www"})
    if wwws:
        return wwws[0], "www (no apex in the list, so the www host)"
    return sorted(concrete, key=lambda h: (h.count("."), h))[0], \
        "fewest labels then alphabetical (no apex and no www in the list)"


def entry_for(doc: dict, slug: str) -> dict | None:
    for e in doc.get("programs") or []:
        if e.get("id") == slug or slug in (e.get("records") or []):
            return e
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--authority", required=True)
    ap.add_argument("--programme", required=True)
    ap.add_argument("--host-only", action="store_true",
                    help="print the host alone on stdout; the rule and the authority line go to stderr")
    args = ap.parse_args(argv)

    doc = yaml.safe_load(open(args.authority, encoding="utf-8")) or {}
    entry = entry_for(doc, args.programme)
    if not entry:
        print("::error::%s is not in the scope authority, so no host can be chosen for it" % args.programme,
              file=sys.stderr)
        return 1
    hosts = patterns(entry)
    host, rule = pick(hosts)
    if not host:
        print("::error::%s carries no concrete host (%s), and a wildcard is not a target"
              % (args.programme, rule), file=sys.stderr)
        return 1
    print("target host: %s" % host, file=sys.stderr)
    print("rule: %s" % rule, file=sys.stderr)
    print("from: authority entry %r, %d in-scope patterns, %d excluded"
          % (entry.get("id"), len(hosts), len(entry.get("excluded") or [])), file=sys.stderr)
    if args.host_only:
        print(host)
    else:
        print("host: %s" % host)
        print("rule: %s" % rule)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Seed hostnames for a run, without building names that cannot exist.

2026-12-16: a run on `www.marionnaud.fr` seeded `api.www.marionnaud.fr`, `app.www.marionnaud.fr` and
`www.www.marionnaud.fr` by prepending a label to a target that already carried one. Six of its 824 URLs were those
hostnames, and the real surface (`api.marionnaud.fr`, `media.marionnaud.fr`, the country sites) was never enumerated
because the run treated `www.` as the root. A permutation that prepends a label to a target with a label produces a
name that cannot resolve, and the run then spends its budget confirming that.

The rule: a seed label is prepended only to a target that is the registrable domain. A target that already carries a
label contributes itself, and the registrable domain it sits under when that domain is given as in-scope - never a new
label in front of it. Every name the rule refuses is written to the record with its reason, so a run counts the
refusal instead of quietly testing an impossible host.
"""
from __future__ import annotations

import argparse
import json
import sys

SEED_LABELS = ("www", "api", "app", "media", "m")
TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "or.jp", "ne.jp",
    "com.br", "com.mx", "com.ar", "com.tr", "com.cn", "com.sg", "com.hk", "com.tw", "co.in", "co.za", "com.pl",
}


def registrable(host: str) -> str:
    """The registrable domain of `host`, as far as this rule needs it."""
    labels = [x for x in (host or "").strip().strip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]).lower() in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def seeds(target: str, in_scope=None):
    """(hosts to seed, refusals with reasons)."""
    t = (target or "").strip().strip(".").lower()
    if not t:
        return [], [{"name": "", "decision": "rejected", "reason": "no target"}]
    root = registrable(t)
    hosts = [t]
    refusals = []
    if t != root:
        for label in SEED_LABELS:
            refusals.append({"name": label + "." + t, "decision": "rejected",
                             "reason": "target already carries a label (%s is not the registrable domain %s); "
                                       "prepending %s would build a name that cannot resolve" % (t, root, label)})
        if in_scope is not None:
            if root in in_scope:
                hosts.append(root)
            else:
                refusals.append({"name": root, "decision": "rejected",
                                 "reason": "registrable domain of the target, but not named in scope"})
        return hosts, refusals
    for label in SEED_LABELS:
        hosts.append(label + "." + t)
    return hosts, refusals


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--in-scope-file", default="")
    ap.add_argument("--record", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    in_scope = None
    if args.in_scope_file:
        try:
            with open(args.in_scope_file, encoding="utf-8") as fh:
                in_scope = {ln.strip().lower() for ln in fh if ln.strip() and not ln.startswith("#")}
        except OSError:
            in_scope = set()

    hosts, refusals = seeds(args.target, in_scope)
    body = "\n".join(hosts) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
    else:
        sys.stdout.write(body)
    if args.record:
        with open(args.record, "w", encoding="utf-8") as fh:
            for r in refusals:
                fh.write(json.dumps(r) + "\n")
    if refusals:
        sys.stderr.write("seed hosts: %d seeded, %d refused (recorded, not tested)\n" % (len(hosts), len(refusals)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

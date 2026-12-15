#!/usr/bin/env python3
"""Refuse a patch that carries the scope records.

`scope/authoritative_scope.yaml`, `scope/published_scope.yaml`, `scope/approvals.yaml` and
`targets-bb.txt` are the map of what this estate is pointed at. They live outside the
repository on purpose, and a public checkout must not hand anyone that map. They end up in
a diff easily: a local build, a test fixture, or a run that wrote them into the tree is
enough, and nothing in `git diff` complains.

Usage:  git diff | python3 scripts/check_patch_scope_data.py
        python3 scripts/check_patch_scope_data.py some.patch

Exit 0 clean, 1 the patch carries a scope record (nothing should be sent), 2 unreadable.
"""
import re
import sys

FORBIDDEN = (
    "scope/authoritative_scope.yaml",
    "scope/published_scope.yaml",
    "scope/approvals.yaml",
    "targets-bb.txt",
)

DIFF_HEADER = re.compile(r"^(?:\+\+\+|---) [ab]/(.+)$")


def paths(text):
    out = set()
    for line in text.splitlines():
        m = DIFF_HEADER.match(line)
        if m:
            out.add(m.group(1).strip())
    return out


def main():
    if len(sys.argv) > 1:
        try:
            text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
        except OSError as ex:
            print("error: cannot read %s: %s" % (sys.argv[1], ex), file=sys.stderr)
            return 2
    else:
        text = sys.stdin.read()
    bad = sorted(p for p in paths(text) if p in FORBIDDEN)
    if bad:
        for p in bad:
            print("REFUSE %s" % p)
        print("\nThis patch carries a scope record. Those files are the map of what the "
              "estate is pointed at and are not in the repository on purpose: they live "
              "outside it, behind BB_SCOPE_DATA. Nothing here should be sent. Remove the "
              "file from the tree (git rm --cached, and delete it) and regenerate the diff.")
        return 1
    print("clean: the patch carries no scope record")
    return 0


if __name__ == "__main__":
    sys.exit(main())

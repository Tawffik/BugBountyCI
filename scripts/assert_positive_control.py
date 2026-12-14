#!/usr/bin/env python3
"""Assert the positive control: the harness still finds a bug it is supposed to find.

The lab has three known defects by construction. The pipeline finds one of them - mass
assignment on /api/me - and the other two are asserted by cause rather than by absence:
a tooling gap (Dalfox not installed) and a configuration gap (no provider key for the IDOR
step). A run that loses a tool must report a tooling gap, not quietly score better.

Exit 0 the control holds, 1 it does not (with the reason on stderr), 2 unreadable input.
"""
import json
import sys

EXPECTED = ["role", "tenant_id"]


def main():
    if len(sys.argv) < 2:
        print("usage: assert_positive_control.py <mass_assignment.json>", file=sys.stderr)
        return 2
    try:
        d = json.load(open(sys.argv[1], encoding="utf-8"))
    except Exception as ex:
        print("error: cannot read %s: %s" % (sys.argv[1], ex), file=sys.stderr)
        return 2

    if d.get("unmeasured"):
        print("the control could not test: %s" % d["unmeasured"], file=sys.stderr)
        print("Set BBCI_LAB_USER and BBCI_LAB_PASS as repository secrets. The lab's own test "
              "accounts go through this same path; nothing is hardcoded, not even for the lab.",
              file=sys.stderr)
        return 1

    stored = sorted(f["field"] for f in (d.get("findings") or []) if f.get("stored"))
    if stored != EXPECTED:
        print("mass assignment no longer reports two stored fields; got %r, expected %r"
              % (stored, EXPECTED), file=sys.stderr)
        return 1

    print("positive control holds: %d endpoint field(s) tested, %d stored (%s)"
          % (d.get("tested", 0), len(stored), ", ".join(stored)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

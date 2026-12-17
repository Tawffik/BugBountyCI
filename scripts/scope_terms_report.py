#!/usr/bin/env python3
"""scope_terms_report - the estate's request terms, in one place, decided by the guard.

    python3 scripts/scope_terms_report.py                     # every live programme
    python3 scripts/scope_terms_report.py --blocking          # only the ones the guard refuses

This report does not decide anything. It asks `scope_guard.state` for each programme's enabled hosts and prints what
the guard answered. That is the whole design: until 2026-12-17 this file carried its own copy of the rule - a literal
`rate_limit_rps` and a literal User-Agent - so when the guard learned three states (`published`, `none_published`,
`unread`) and `automation: manual_only`, the report kept refusing three programmes the guard had begun allowing, and
reported "6 of 14 would pass" where the guard allowed 8. Two implementations of one rule is the defect; the wrong
implementation is only how it showed.

A programme's state is the best answer any of its enabled hosts gets, because a programme can start a run if any host
it enables can. When no host is allowed, the state is the strictest refusal among them: `manual_only` outranks
`unread`, because a programme whose own words forbid the run is not merely unread.

Exit 0 when every live programme is allowed, 1 when any is refused, 2 cannot read the authority.
"""
import argparse
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "scope"))
import scope_guard as g  # noqa: E402

STRICTNESS = ["manual_only", "unread", "no_pacing", "no_headers", "prose_user_agent", "no_user_agent",
              "header_shape", "not_in_authority"]


def programme_state(prog, authority):
    """The guard's verdict for one programme, over the hosts it enables."""
    hosts = [e.get("pattern") for e in (prog.get("in_scope") or []) if e.get("pattern")]
    if not hosts:
        return {"state": "no_enabled_host", "host": None, "rps": None, "paced_by": None, "message": None}
    verdicts = []
    for pattern in hosts:
        host = pattern.replace("*.", "www.")
        v = g.state(host, authority)
        v["pattern"] = pattern
        verdicts.append(v)
        if v["allowed"]:
            return v
    for state in STRICTNESS:
        for v in verdicts:
            if v["state"] == state:
                return v
    return verdicts[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--authority", default=None)
    ap.add_argument("--blocking", action="store_true", help="only the programmes the guard refuses")
    a = ap.parse_args()

    authority = a.authority
    if authority is None:
        try:
            authority = g.authority_path()
        except Exception as e:  # noqa: BLE001 - an unreadable path is "cannot read the file", exit 2
            print(f"cannot read the authority: {e}", file=sys.stderr)
            return 2
    try:
        with open(authority, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except Exception as e:  # noqa: BLE001
        print(f"cannot read {authority}: {e}", file=sys.stderr)
        return 2

    live = [p for p in doc.get("programs", []) if p.get("live")]
    counts = {}
    lines = []
    for prog in sorted(live, key=lambda p: p.get("id", "")):
        v = programme_state(prog, authority)
        state = v["state"]
        counts[state] = counts.get(state, 0) + 1
        if a.blocking and v.get("allowed"):
            continue
        if state == "no_enabled_host":
            detail = "no enabled host, so nothing can be dispatched for it"
        elif v.get("allowed"):
            basis = "published" if state == "published" else state
            detail = f"rps {v['rps']} ({basis})"
            if v.get("paced_by"):
                detail += f" - {v['paced_by']}"
        else:
            detail = v.get("message") or state
        lines.append((state, prog.get("id", "?"), detail))

    for state, pid, detail in lines:
        mark = "OK  " if state in ("published", "none_published") else "REF "
        print(f"{mark}{state:<16} {pid:<22} {detail}")

    ready = counts.get("published", 0) + counts.get("none_published", 0)
    manual = counts.get("manual_only", 0)
    unread = counts.get("unread", 0)
    nohost = counts.get("no_enabled_host", 0)
    other = sum(n for s, n in counts.items() if s not in
                ("published", "none_published", "manual_only", "unread", "no_enabled_host"))
    print()
    line = f"{ready} ready, {manual} manual_only, {unread} unread, {nohost} with no enabled host"
    if other:
        line += f", {other} refused for another reason"
    print(line + f"  (of {len(live)} live programmes)")
    return 0 if ready == len(live) else 1


if __name__ == "__main__":
    sys.exit(main())

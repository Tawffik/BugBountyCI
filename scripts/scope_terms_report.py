#!/usr/bin/env python3
"""scope_terms_report - which programmes the guard would refuse, and what each one is missing.

The guard refuses a request when the authority records no rate or no usable headers for the
programme. This prints that state per programme, with the policy source the authority already
carries, so the gap can be filled from the programme's own page rather than guessed.

    python3 scripts/scope_terms_report.py            # every live programme
    python3 scripts/scope_terms_report.py --blocking # only the ones the guard would refuse

Exit 0 when every live programme would pass, 1 when any would be refused, 2 cannot read the file.
Nothing here writes: filling the authority is a policy read by a person or a lane, not a default.
"""
import argparse
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scope"))
import scope_paths  # noqa: E402


def authority_path() -> str:
    """The authority lives outside the repository; see scope/scope_paths.py."""
    return scope_paths.authority()


def usable_agent(headers):
    for entry in headers or []:
        if ":" not in entry:
            return False, f"entry {entry!r} is not 'Name: value'"
        name, _, value = entry.partition(":")
        if name.strip().lower() == "user-agent":
            value = value.strip()
            if not value:
                return False, "User-Agent recorded with no value"
            if " " in value and "/" not in value:
                return False, f"User-Agent {value!r} is a description, not a value"
            return True, value
    return False, "no User-Agent among required_headers"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--blocking", action="store_true")
    ap.add_argument("--authority", default=None)
    a = ap.parse_args()
    try:
        d = yaml.safe_load(open(a.authority, encoding="utf-8"))
    except Exception as e:
        print(f"cannot read {a.authority}: {e}", file=sys.stderr)
        return 2
    progs = [p for p in d.get("programs", []) if p.get("live")]
    blocked = []
    for p in sorted(progs, key=lambda x: x.get("id", "")):
        pid = p.get("id", "?")
        rps = p.get("rate_limit_rps")
        ok_ua, why = usable_agent(p.get("required_headers"))
        reasons = []
        if rps is None:
            reasons.append("no rate_limit_rps")
        if not ok_ua:
            reasons.append(why)
        if reasons:
            blocked.append((pid, reasons, p.get("source")))
            if not a.blocking:
                print(f"REFUSED  {pid:<24} {'; '.join(reasons)}")
                print(f"         source: {p.get('source') or '(no source recorded)'}")
    total = len(progs)
    print()
    print(f"{total - len(blocked)} of {total} live programmes would pass the guard; "
          f"{len(blocked)} would be refused.")
    if a.blocking:
        for pid, reasons, src in blocked:
            print(f"{pid}\t{'; '.join(reasons)}\t{src or ''}")
    return 0 if not blocked else 1


if __name__ == "__main__":
    raise SystemExit(main())

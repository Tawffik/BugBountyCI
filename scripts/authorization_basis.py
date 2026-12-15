#!/usr/bin/env python3
"""Refuse to start a run whose authorisation basis is not declared.

Run 49587074035's own handoff says what its scope was and not what its authority was: `target_profile.json` carries
`"authorization": "UNKNOWN"`, `"program": ""` and `"platform": "unknown"` beside a pinned `scope_hash`. A run in that
state cannot say whether it was allowed to touch the target, and the artefact hands that gap to the next stage.

This is the guard, not the field. It answers one question before anything is sent: does this run know what it is
allowed to work and on whose written scope? Three things have to be true, and each refusal names which one is missing:

  1. a scope file that exists and lists at least one entry;
  2. the programme or authority the scope came from, named;
  3. the scope declared as the programme's written scope (the `--authorized` half), because a scope the estate wrote
     for itself is not an authorisation.

Exit 0 when all three hold. Exit 1 with one line naming what is missing otherwise. `--print-only` reports the verdict
without the exit code, for a caller that wants to record it.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def verdict(scope_file: str | None, program: str | None, authorized: bool) -> tuple[bool, str]:
    """(may_start, reason). The reason is the sentence a refusal prints, and it names the missing half."""
    path = Path(scope_file) if scope_file else None
    if path is None or not path.is_file():
        return False, f"no scope file at {scope_file or '(none given)'}: the run cannot say what it may touch"
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return False, f"the scope file {path} lists nothing: an empty scope is not an authorisation"
    if not str(program or "").strip():
        return False, "no programme named: the run cannot say whose written scope this is"
    if not authorized:
        return False, ("the scope is not declared as the programme's written scope: pass --authorized only when the "
                       "file is the programme's own published scope, not one this estate wrote")
    return True, f"authorised: {len(lines)} scope entries for {str(program).strip()} from {path}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scope-file", default="scope.txt")
    ap.add_argument("--program", default="", help="the programme or authority the scope came from")
    ap.add_argument("--authorized", action="store_true", help="the scope file is the programme's own written scope")
    ap.add_argument("--print-only", action="store_true", help="print the verdict, exit 0 either way")
    args = ap.parse_args(argv)
    ok, reason = verdict(args.scope_file, args.program, args.authorized)
    print(("AUTHORIZED  " if ok else "REFUSED     ") + reason)
    if args.print_only:
        return 0
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

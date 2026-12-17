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
     for itself is not an authorisation;
  4. the scope file actually carries entries **for that programme**. Added 2026-12-16, after this guard printed
     "authorised: 1322 scope entries for doctolib" and then "authorised: 1322 scope entries for aswatson" from the same
     file in the same minute: it was counting the whole file and only checking that a name had been supplied. A name is
     not a scope. The workflow hands this guard the derived `published_scope.yaml`, which carries every programme's
     hosts, so without this check "authorised for X" meant "somebody typed X".

Exit 0 when all three hold. Exit 1 with one line naming what is missing otherwise. `--print-only` reports the verdict
without the exit code, for a caller that wants to record it.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# `program: <slug>` on a published-scope row. Anchored so a nested `programs:` key or a note is not mistaken for one.
PROGRAM_LINE = re.compile(r"^\s*program:\s*(.+?)\s*$")
# `in_scope: true|false` on a published-scope row. 2026-12-17: the guard printed "authorised: 26 scope entries
# for ifood" on a list holding 16 in scope and 10 excluded, because it counted every row the programme owned.
# The number is read by a person to decide whether a run may start, so it prints the split and keeps the
# excluded count visible: a programme whose exclusions are growing is worth seeing.
IN_SCOPE_LINE = re.compile(r"^\s*in_scope:\s*(true|false)\s*$", re.I)


def _in_scope_split(lines, name):
    """(in_scope, excluded) for the named programme's rows, or None when the rows carry no flag."""
    current = None
    inside = excluded = seen = 0
    for ln in lines:
        m = PROGRAM_LINE.match(ln)
        if m:
            current = m.group(1).strip().strip("'\"").lower()
            continue
        m = IN_SCOPE_LINE.match(ln)
        if m and current == name.lower():
            seen += 1
            if m.group(1).lower() == "true":
                inside += 1
            else:
                excluded += 1
    return (inside, excluded) if seen else None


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
    # 4. The entries have to belong to the named programme. `published_scope.yaml` rows carry `program: <slug>`, and
    # the same file answers for every programme in it - which is exactly how one guard called two different targets
    # authorised off one 1322-line list. Count the named programme's rows, not the file's lines.
    name = str(program).strip()
    programs = []
    for ln in lines:
        m = PROGRAM_LINE.match(ln)
        if m:
            programs.append(m.group(1).strip().strip("'\""))
    if programs:
        mine = sum(1 for p in programs if p.lower() == name.lower())
        if mine == 0:
            others = sorted(set(p for p in programs if p.lower() != name.lower()))
            sample = ", ".join(others[:6]) + (" ..." if len(others) > 6 else "")
            return False, (f"the scope file {path} carries no entry for programme '{name}': it holds {len(programs)} "
                           f"entries for {len(others)} other programme(s) ({sample}). A name was supplied; this is not "
                           f"that programme's scope.")
        split = _in_scope_split(lines, name)
        if split is None:
            return True, f"authorised: {mine} scope entries for {name} from {path}"
        inside, excluded = split
        return True, (f"authorised: {mine} scope entries for {name}: {inside} in scope, {excluded} excluded, "
                      f"from {path}")
    # A file with no `program:` rows cannot be attributed to a programme at all. It is still accepted when the caller
    # declared it as the programme's own written scope, but the verdict says so rather than implying attribution.
    return True, (f"authorised: {len(lines)} scope entries for {name} from {path} (this file carries no per-programme "
                  f"rows, so the entries are not attributable to '{name}' - the count is the file's, not the "
                  f"programme's)")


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

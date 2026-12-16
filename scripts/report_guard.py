#!/usr/bin/env python3
"""Refuse to ship a report that still reads like a template.

Run 49745194096 produced `ai/security_report.md`, 8,649 bytes of model-written narrative, and line 16 of it reads:

    **Prepared by:** [Your Name], Senior Bug-Bounty Hunter

That file is exported as the "Professional Report" of a run. A placeholder author is not a formatting problem: it is
the one line a programme's triager reads first, and it says the report was assembled by something that did not know
whose work it was. The same file carried five `[UNVERIFIED]` URLs - honest markers, but only honest while the banner
that explains them is present.

So this guard refuses four things by name, each with the line that carries it:

  1. a placeholder identity or author (`[Your Name]`, `<Your`, `YOUR NAME`, `Prepared by: [`, `TODO`, `FIXME`, `XXX`,
     `Lorem ipsum`);
  2. an `[UNVERIFIED]` marker in a document that does not carry the warning banner explaining what the marker means;
  3. an empty report - a report with no headings is not a quiet report, it is a report that was never written;
  4. a report whose target does not appear in it, which means the template was filled for something else.

Exit 0 clean, 1 on any refusal, 2 usage. `--json` for a machine-readable verdict.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

PLACEHOLDER_PATTERNS = [
    (re.compile(r"\[\s*your\s+name\s*\]", re.I), "placeholder author: [Your Name]"),
    (re.compile(r"<\s*your[^>]*>", re.I), "placeholder identity: <Your ...>"),
    (re.compile(r"\byour\s+name\b", re.I), "placeholder identity: 'Your Name'"),
    (re.compile(r"prepared\s+by\s*:\s*\[", re.I), "placeholder author: 'Prepared by: ['"),
    (re.compile(r"\bTODO\b"), "unfinished marker: TODO"),
    (re.compile(r"\bFIXME\b"), "unfinished marker: FIXME"),
    (re.compile(r"\bXXX\b"), "unfinished marker: XXX"),
    (re.compile(r"lorem\s+ipsum", re.I), "filler text: lorem ipsum"),
]
UNVERIFIED = re.compile(r"\[UNVERIFIED\]")
# The banner the pipeline writes above model prose. Without it, an [UNVERIFIED] marker is unexplained.
BANNER = re.compile(r"AI-generated narrative|not independently verified", re.I)


def check_text(text, target=""):
    """[(line_no, reason, line)] for every refusal."""
    problems = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        for pattern, reason in PLACEHOLDER_PATTERNS:
            if pattern.search(line):
                # one refusal per line: the first pattern that matches is the sentence a reader needs, and a second
                # match on the same line is the same defect counted twice.
                problems.append((i, reason, line.strip()[:160]))
                break
    if UNVERIFIED.search(text) and not BANNER.search(text):
        first = next((i for i, ln in enumerate(lines, 1) if UNVERIFIED.search(ln)), 0)
        problems.append((first, "an [UNVERIFIED] marker with no banner explaining it - the marker is only honest next "
                                "to the sentence that says the prose is model-written and unchecked", ""))
    if not any(ln.lstrip().startswith("#") for ln in lines):
        problems.append((0, "the report has no headings: an empty report is not a quiet report, it is one that was "
                            "never written", ""))
    if target and target.lower() not in text.lower():
        problems.append((0, "the report does not name its own target (%s), so the template was filled for something "
                            "else" % target, ""))
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="report file(s) to check")
    ap.add_argument("--target", default="", help="the target the report must name")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    all_problems = []
    for path in args.paths:
        if not os.path.isfile(path):
            all_problems.append((path, 0, "no such file", ""))
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for line_no, reason, line in check_text(text, args.target):
            all_problems.append((path, line_no, reason, line))

    if args.json:
        print(json.dumps({"clean": not all_problems,
                          "problems": [{"file": f, "line": n, "reason": r, "text": t}
                                       for f, n, r, t in all_problems]}, indent=2))
    else:
        for f, n, r, t in all_problems:
            where = "%s:%d" % (f, n) if n else f
            print("REFUSED  %s  %s%s" % (where, r, ("  | " + t) if t else ""))
        if not all_problems:
            print("CLEAN - no placeholder identity, no unexplained [UNVERIFIED], a heading, and the target is named")
    return 0 if not all_problems else 1


if __name__ == "__main__":
    raise SystemExit(main())

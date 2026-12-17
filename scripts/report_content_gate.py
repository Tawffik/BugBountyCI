#!/usr/bin/env python3
"""report_content_gate - the emptiness test that decides whether a run has anything to report.

It exists as a module rather than as a line inside a step because it is the one decision that must read the RAW
bodies, not the wrapped blocks that go into the prompt. On 2026-12-17 the phases began wrapping target text before
building their prompts, and a `has=any(v.strip() not in empty_markers ...)` over the values that go into the prompt
would have read `<<<CTX3>>>` for every source: non-empty, so every run would have reported "there is something to
report". A run that always reports something is worse than one that reports nothing, and it looks like success.

    has = report_content_gate.has_findings(raw_values)          # raw bodies, never placeholders

`has_findings` refuses a placeholder instead of answering about it, so the mistake is a loud error in the run rather
than a confident wrong answer.
"""
from __future__ import annotations

import re
import sys
from typing import Iterable, Optional

PLACEHOLDER = re.compile(r"^<<<CTX\d+>>>$")
DEFAULT_EMPTY = ("", "N/A", "[]", "{}", "null", "None",
                 "No XXE findings", "No GraphQL findings", "No IDOR findings")


class PlaceholderInEmptinessTest(ValueError):
    """The caller handed this test a wrapped-block marker, so its answer would be about the marker, not the source."""


def has_findings(values: Iterable[str], empty: Optional[Iterable[str]] = None) -> bool:
    """True when at least one source carries something that is not one of the empty markers."""
    markers = tuple(DEFAULT_EMPTY if empty is None else empty)
    for value in values:
        text = "" if value is None else str(value)
        if PLACEHOLDER.match(text.strip()):
            raise PlaceholderInEmptinessTest(
                f"the emptiness test was handed {text.strip()!r} instead of the raw body: the prompt carries the "
                f"wrapped block and this test must read the raw value beside it")
        if text.strip() not in markers:
            return True
    return False


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: report_content_gate.py FILE [FILE ...]  (raw bodies; exit 0 when there is something to report)",
              file=sys.stderr)
        return 2
    values = []
    for path in argv:
        try:
            values.append(open(path, encoding="utf-8", errors="replace").read())
        except OSError:
            values.append("")
    try:
        found = has_findings(values)
    except PlaceholderInEmptinessTest as exc:
        print(f"report_content_gate: {exc}", file=sys.stderr)
        return 2
    print("findings" if found else "nothing-to-report")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Flatten corsy's JSON into the lines the findings file holds.

This was a python program inside a bash double-quoted string in scripts/run_late_fed_scanners.sh, which
is the shape that made scripts/late_scanner_states.py untestable before it was extracted for the same
reason. It is a script now because the chunked runner needs it as a transform: corsy writes one JSON
document per chunk, and the merged findings file has to hold lines.

LENIENT ON PURPOSE. A document it cannot parse is printed as it stands rather than dropped: a chunk's
raw output is the only record of what that chunk saw, and a silent drop is how a scanner's output
becomes a clean empty file.
"""
from __future__ import annotations

import json
import sys


def flatten(raw: str) -> list[str]:
    try:
        data = json.loads(raw)
    except ValueError:
        return [line for line in raw.splitlines() if line.strip()]
    lines: list[str] = []
    if isinstance(data, dict):
        for host, findings in data.items():
            lines.append("%s: %s" % (host, findings))
    elif isinstance(data, list):
        lines = [json.dumps(x) for x in data]
    elif raw.strip():
        lines = [str(data)]
    return lines


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("flatten_corsy: a JSON path is required", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError as exc:
        print("flatten_corsy: %s: %s" % (argv[0], exc), file=sys.stderr)
        return 2
    for line in flatten(raw):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

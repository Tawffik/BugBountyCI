#!/usr/bin/env python3
"""red_list.py — the estate's red gates, split by why they are red.

A count of failures is not a work list. On 2026-12-16 this repository had 21 failing tests
that read as 21 problems and were two decisions: one gate landed without its callers updated
(15), and one pin was invalidated by a later commit that removed a workflow step (6).

Four buckets, and only the last one is a defect nobody has looked at:

  RECORD   a committed record disagrees with the thing it describes - a transcript pinned to
           a workflow that changed, a contract that is stale against its generator.
  CALLER   a gate is right and the code that calls it was not updated: the check refuses, the
           caller still expects it to pass.
  CHECK    the check itself is wrong - it measures the data it happens to have, or asserts
           something that was true once.
  UNLOOKED nothing in the message says what this is. This is the number that should be zero,
           and it is a floor: a failure whose message happens to match a pattern is filed
           under that pattern even if nobody has actually looked at it.

    python3 scripts/red_list.py                 # run the suite and classify
    python3 scripts/red_list.py --log /tmp/pytest.log
"""
from __future__ import annotations

import argparse
import collections
import re
import subprocess
import sys

RECORD = (
    "recorded against a different", "is stale against", "sha256 changed",
    "does not match the workflow", "record disagrees", "contract", "stale",
)
CALLER = (
    "handoff refused", "refused:", "wrote scope-verdict", "returncode", "assert 1 == 0",
    "expected 0", "exit code",
)


def classify(line: str) -> str:
    low = line.lower()
    if any(p in low for p in RECORD):
        return "RECORD"
    if any(p in low for p in CALLER):
        return "CALLER"
    return "UNLOOKED"


def run_suite(log: str | None) -> str:
    if log:
        return open(log, encoding="utf-8", errors="replace").read()
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=line"],
                          capture_output=True, text=True)
    return proc.stdout + proc.stderr


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default=None, help="a saved pytest log instead of a fresh run")
    a = ap.parse_args(argv)

    text = run_suite(a.log)
    # pytest --tb=line prints one "FAILED path::test" line per failure, and one
    # "path:line: AssertionError: ..." line per failure above it.
    failed = re.findall(r"^FAILED (\S+)", text, re.M)

    buckets: dict[str, list[str]] = collections.defaultdict(list)
    for path in failed:
        # One test at a time, because a summary line truncates the message and the message is
        # the whole classification. Twenty-one extra runs of a single test is a second or two
        # each; a wrong bucket is a work list that sends someone to the wrong file.
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "--tb=line", path],
                              capture_output=True, text=True)
        # The message can be in the assertion, in the process output the test captured, or
        # nowhere: classify on everything the single run printed.
        output = proc.stdout + proc.stderr
        buckets[classify(f"{path} {output}")].append(path)

    print(f"red gates: {len(failed)}")
    for name in ("RECORD", "CALLER", "CHECK", "UNLOOKED"):
        print(f"  {name:9s} {len(buckets[name])}")
    if buckets["UNLOOKED"]:
        print("\nnobody has looked at these:")
        for path in buckets["UNLOOKED"]:
            print(f"  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

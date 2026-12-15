#!/usr/bin/env python3
"""Which URL file a consumer should read, decided by what the consumer does with it.

Two files exist because two questions are asked of the same run and they are not the same
question:

  urls/all.txt           what collection achieved. Every URL the run found, in scope or not.
  urls/all_in_scope.txt  what we are allowed to touch. The collected set after the scope
                         filter, which never writes over its input.

A consumer that SENDS REQUESTS - a prober, a fuzzer, a scanner feed, a candidate generator
that will be probed - reads the in-scope file. Anything else is a request to infrastructure
we were not granted, which is the difference between a finding and an incident.

A consumer that MEASURES THE RUN - a count, a funnel row, a health line, an export - reads
the collected file. A measurement consumer reading the filtered set would report the
filter's opinion as the run's output, which is the confusion that cost 2026-12-15: the
filter kept 0 of 661 URLs and the run read as a target with nothing on it.

A consumer that does BOTH reads both and prints two numbers - "0 findings over 661
collected, 0 in scope" is a sentence a reader can act on; "0" is not.

Usage:
    from url_source import url_file
    path = url_file(rd, "hunt")      # urls/all_in_scope.txt
    path = url_file(rd, "measure")   # urls/all.txt

Why a function and not a constant: the answer depends on the consumer, so the consumer has
to say which it is. A shared constant would make the choice invisible, and the invisible
choice is what went wrong.
"""
from __future__ import annotations

import os

COLLECTED = os.path.join("urls", "all.txt")
IN_SCOPE = os.path.join("urls", "all_in_scope.txt")

PURPOSES = ("hunt", "measure")


def url_file(results_dir: str, purpose: str) -> str:
    if purpose not in PURPOSES:
        raise ValueError("purpose must be one of %s, not %r" % (", ".join(PURPOSES), purpose))
    rel = IN_SCOPE if purpose == "hunt" else COLLECTED
    return os.path.join(results_dir, rel)


def read_urls(results_dir: str, purpose: str) -> list[str]:
    """The lines of the file this purpose should read, or [] when it is absent.

    An absent in-scope file is NOT an empty in-scope set: it means the filter never ran.
    The caller gets [] and should say so rather than report zero findings.
    """
    path = url_file(results_dir, purpose)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []

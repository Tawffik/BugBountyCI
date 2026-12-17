#!/usr/bin/env python3
"""One number for a run: the largest context any single model call carried.

Why: the method work measured 8% true positives at 27k tokens against 1% at 100k, same model and target, so a unit
should carry 25 to 30k and be split past 40k. The door records `context_tokens` on every call it makes, in
`meta/fence-events.jsonl`. Nobody was reading it, and a number nobody can find is a number nobody checks.

This writes `meta/context-tokens.json` with that maximum and prints one line. It reads only the run's own events
file, invents nothing, and says `null` rather than 0 when there were no calls - a run with no model calls has no
context figure, and 0 would read as a very efficient run.

Usage: python3 scripts/context_budget.py --results results/<RUN>
Exit: 0 wrote the file (or nothing to write), 1 the events file is missing.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# A unit above this carried more context than the method work says a unit should, and is a split candidate.
SPLIT_ABOVE = 40000


def read_events(results: Path) -> list[dict]:
    path = results / "meta" / "fence-events.jsonl"
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            rows.append({"kind": "unparseable", "line": line[:200]})
    return rows


def summarise(rows: list[dict]) -> dict:
    calls = [r for r in rows if isinstance(r, dict) and r.get("kind") == "call"]
    sizes = [r["context_tokens"] for r in calls
             if isinstance(r.get("context_tokens"), int)]
    biggest = max(sizes) if sizes else None
    return {
        "schema": "bugbountyci.context_tokens.v1",
        "max_context_tokens": biggest,
        "calls": len(calls),
        "calls_with_context_tokens": len(sizes),
        "split_above": SPLIT_ABOVE,
        "over_split_threshold": bool(biggest is not None and biggest > SPLIT_ABOVE),
        "estimate": "four bytes of prompt per token, from scripts/model_call.py estimate_tokens",
        "note": ("no model call carried a context_tokens field: the door that wrote these events predates the field"
                 if calls and not sizes else
                 "no model calls in this run, so there is no context figure" if not calls else ""),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", required=True, help="results/<RUN> directory")
    args = ap.parse_args(argv)
    results = Path(args.results)
    events = results / "meta" / "fence-events.jsonl"
    if not events.is_file():
        print(f"no fence events at {events}: this run made no fenced model call, so there is no context figure",
              file=sys.stderr)
        return 1
    summary = summarise(read_events(results))
    out = results / "meta" / "context-tokens.json"
    out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["max_context_tokens"] is None:
        print(f"context_tokens: none recorded ({summary['note'] or 'no calls carried the field'})")
    else:
        print(f"context_tokens: max {summary['max_context_tokens']} over {summary['calls_with_context_tokens']} "
              f"call(s){' - over the %d split threshold' % SPLIT_ABOVE if summary['over_split_threshold'] else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

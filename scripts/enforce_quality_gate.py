#!/usr/bin/env python3
"""Fail the job when the quality gate reports status=error for a core phase.

Reads <results-dir>/meta/quality_gate.json (written by build_quality_gate.py).
Exit 1 if any core phase in `phases_checked` has status "error" (case-insensitive).
`partial` does not fail the job (it already marks the run BLOCKED in the report).
A missing or unreadable gate file does not fail the job (gate infrastructure absent); it prints a note.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def check(rd: Path) -> tuple[int, list[str]]:
    p = rd / "meta" / "quality_gate.json"
    if not p.is_file():
        return 0, [f"note: {p} not found, gate not enforced"]
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 0, [f"note: {p} unreadable, gate not enforced"]
    phases = data.get("phases_checked") if isinstance(data, dict) else None
    if not isinstance(phases, dict):
        return 0, ["note: no phases_checked in gate file, gate not enforced"]
    bad = sorted(k for k, v in phases.items() if str(v or "").lower() == "error")
    if bad:
        return 1, [f"quality gate: core phase(s) in ERROR: {', '.join(bad)}"]
    return 0, ["quality gate: no core phase in ERROR"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args(argv)
    rc, msgs = check(Path(args.results_dir))
    for m in msgs:
        print(m, file=sys.stderr if rc else sys.stdout)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

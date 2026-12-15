#!/usr/bin/env python3
"""Record what the toolchain was missing, at the start and after the install steps.

`Verify Toolchain` used to print `Total missing: 24`, and that number was the whole
record. Twenty-four tools absent at the start is not a result about the target and not
a zero either: it is a run that is not_configured until the install steps finish, and
whatever survives them decides which stages can measure anything at all.

Two writes, one file (meta/toolchain.json):

  --when start   {"checked": 24, "missing_at_start": [...], "missing_after_install": []}
  --when after   fills missing_after_install from the Verify Tools output

The funnel reads that file and prints one row: `not_configured (<tools still absent>)`
or `ok (24 of 24 installed during the run)`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def read_names(path: Path, marker: str) -> list[str]:
    if not path.is_file():
        return []
    names = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if marker in line:
            name = line.replace("\u26a0\ufe0f", "").replace("missing", "").strip()
            if name:
                names.append(name)
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--when", choices=("start", "after"), required=True)
    ap.add_argument("--checked", type=int, default=24)
    args = ap.parse_args()

    rd = Path(args.results_dir)
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    path = rd / "meta" / "toolchain.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}

    if args.when == "start":
        missing = [l.strip() for l in
                   (rd / ".tmp" / "tools_missing_at_start.txt").read_text(
                       encoding="utf-8", errors="replace").splitlines() if l.strip()] \
            if (rd / ".tmp" / "tools_missing_at_start.txt").is_file() else []
        data = {"checked": args.checked, "missing_at_start": missing,
                "missing_after_install": []}
        print(f"toolchain: {len(missing)} of {args.checked} tool(s) absent at the start "
              f"of the run ({', '.join(missing) or 'none'}) - not_configured until the "
              f"install steps finish, never a zero")
    else:
        after = read_names(rd / ".tmp" / "tools_verified.txt", "missing")
        data["missing_after_install"] = after
        data.setdefault("checked", args.checked)
        print(f"toolchain: {len(after)} tool(s) still absent after install "
              f"({', '.join(after) or 'none'}) - the funnel row reads this number")

    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

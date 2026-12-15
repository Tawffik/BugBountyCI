#!/usr/bin/env python3
"""The pin is a contract only if the documented URL serves it.

`scope/PUBLISHED_SCOPE.json` is read by consumers at a fixed URL on the default branch:

  https://raw.githubusercontent.com/Tawffik/BugBountyCI/main/scope/PUBLISHED_SCOPE.json

A file that exists only on a branch is a promise, not a publication - it was promised to another lane on
2026-12-15 and served 404 twice, because the file had only ever been pushed to `lane-chain-audit`. This
compares what the URL actually serves with what the tree holds and fails when they differ, so that gap
cannot be silent again.

Usage: check_published_pin.py --served <file fetched from the URL> --tree scope/PUBLISHED_SCOPE.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _load(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as ex:
        print(f"published pin: cannot read {path}: {ex}")
        return {}
    return doc if isinstance(doc, dict) else {}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--served", required=True)
    ap.add_argument("--tree", required=True)
    a = ap.parse_args(argv)
    served, tree = _load(Path(a.served)), _load(Path(a.tree))
    if not served:
        print("published pin: the documented URL served nothing this check could read")
        return 1
    if not tree:
        print(f"published pin: no readable {a.tree} in the tree")
        return 1
    if served.get("current") != tree.get("current"):
        print("published pin: the URL serves current=%s and the tree holds current=%s. The pin a consumer "
              "reads is not the pin this tree publishes." % (str(served.get("current"))[:12],
                                                             str(tree.get("current"))[:12]))
        return 1
    if len(served.get("entries") or {}) < len(tree.get("entries") or {}):
        print("published pin: the URL serves %d entries and the tree holds %d - the served pin is behind"
              % (len(served.get("entries") or {}), len(tree.get("entries") or {})))
        return 1
    print("published pin: the documented URL serves this tree's pin (current=%s, %d entries)"
          % (str(tree.get("current"))[:12], len(tree.get("entries") or {})))
    return 0


if __name__ == "__main__":
    sys.exit(main())

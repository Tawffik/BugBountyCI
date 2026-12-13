#!/usr/bin/env python3
"""Repack .github/workflows/zero-track-hunter.yml into the drift-check payload.

`scripts/assemble_workflow.py --check` (ci-tests.yml, "Payload drift gate")
compares the gzip+base64 payload parts with the committed workflow. Any edit to
the workflow has to be repacked or that gate fails.

  python3 scripts/pack_workflow.py --check   # is the payload in sync?
  python3 scripts/pack_workflow.py --write   # rewrite the parts from the workflow

Deterministic: gzip mtime is zeroed, so the same workflow always produces the
same parts.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARTS = ROOT / ".github" / "workflows" / "_payload"
CURRENT = ROOT / ".github" / "workflows" / "zero-track-hunter.yml"
N_PARTS = 7


def pack(data: bytes) -> str:
    return base64.b64encode(gzip.compress(data, mtime=0)).decode()


def existing() -> str:
    parts = sorted(PARTS.glob("part_*.b64"), key=lambda p: int(p.stem.split("_")[1]))
    return "".join(p.read_text().strip() for p in parts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Repack the workflow drift payload.")
    ap.add_argument("--write", action="store_true", help="rewrite part_*.b64")
    ap.add_argument("--check", action="store_true", help="compare payload with the workflow")
    a = ap.parse_args(argv)

    data = CURRENT.read_bytes()
    want = pack(data)
    have = existing()

    if a.check or not a.write:
        same = want == have
        print(f"workflow_bytes={len(data)} payload_b64_bytes={len(want)} in_sync={same}")
        return 0 if same else 1

    step = -(-len(want) // N_PARTS)
    PARTS.mkdir(parents=True, exist_ok=True)
    for old in PARTS.glob("part_*.b64"):
        old.unlink()
    for i in range(N_PARTS):
        chunk = want[i * step:(i + 1) * step]
        (PARTS / f"part_{i}.b64").write_text(chunk + "\n")
    print(f"wrote {N_PARTS} parts, {len(want)} b64 bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

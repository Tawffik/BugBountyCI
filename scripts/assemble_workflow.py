#!/usr/bin/env python3
"""Assemble the Zero Track workflow from gzip+base64 payload parts.

The payload is a recovery/drift-detection artifact, **not** the source of truth.
The canonical workflow is `.github/workflows/zero-track-hunter.yml`.

Safety:
  * By default this writes to stdout (no file is modified).
  * Use ``--out PATH`` to write an explicit target.
  * ``--check`` compares the assembled bytes with the committed workflow and
    exits non-zero on drift (no writes).
  * ``--write-current`` is required to overwrite the committed workflow; use it
    only when you deliberately intend to restore from the payload.

Usage:
  python3 scripts/assemble_workflow.py --check
  python3 scripts/assemble_workflow.py --out /tmp/zero-track.yml
  python3 scripts/assemble_workflow.py --write-current
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARTS_DIR = ROOT / ".github" / "workflows" / "_payload"
CURRENT = ROOT / ".github" / "workflows" / "zero-track-hunter.yml"


def load_parts() -> list[Path]:
    parts = sorted(PARTS_DIR.glob("part_*.b64"), key=lambda p: int(p.stem.split("_")[1]))
    if not parts:
        raise SystemExit(f"no payload parts found in {PARTS_DIR}")
    return parts


def assemble() -> bytes:
    parts = load_parts()
    b64 = "".join(p.read_text().strip() for p in parts)
    try:
        return gzip.decompress(base64.b64decode(b64))
    except Exception as exc:  # corrupt/truncated payload
        raise SystemExit(f"payload decode failed ({len(parts)} parts): {exc}")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Assemble/validate the Zero Track workflow payload.")
    ap.add_argument("--out", help="Write assembled bytes to this path")
    ap.add_argument("--check", action="store_true", help="Compare payload with the committed workflow")
    ap.add_argument("--write-current", action="store_true",
                    help="Overwrite the committed workflow (explicit restore only)")
    ap.add_argument("--write-payload", action="store_true",
                    help="Regenerate the payload parts from the committed workflow (after an intentional edit)")
    ap.add_argument("--json", action="store_true", help="Machine-readable summary")
    args = ap.parse_args(argv)

    if args.write_payload:
        raw = CURRENT.read_bytes()
        if not raw:
            raise SystemExit(f"no committed workflow at {CURRENT}")
        PARTS_DIR.mkdir(parents=True, exist_ok=True)
        b64 = base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")
        chunk = 17600  # 176 lines of 100, the shape the committed parts already have
        chunks = [b64[i:i + chunk] for i in range(0, len(b64), chunk)]
        if len(chunks) > 1 and len(chunks[-1]) < 1024:
            last = chunks.pop()
            chunks[-1] = chunks[-1] + last
        for p in sorted(PARTS_DIR.glob("part_*.b64")):
            p.unlink()
        for i, c in enumerate(chunks):
            wrapped = "\n".join(c[j:j + 100] for j in range(0, len(c), 100))
            (PARTS_DIR / f"part_{i}.b64").write_text(wrapped + "\n")
        print(f"wrote {len(chunks)} payload parts from {CURRENT} ({len(raw)} bytes)")
        return 0

    raw = assemble()
    parts = load_parts()
    current = CURRENT.read_bytes() if CURRENT.exists() else b""

    if args.check:
        same = raw == current
        if args.json:
            import json
            print(json.dumps({
                "parts": len(parts),
                "payload_bytes": len(raw),
                "current_bytes": len(current),
                "payload_sha256": sha(raw),
                "current_sha256": sha(current),
                "match": same,
            }, indent=2))
        else:
            print(f"parts={len(parts)} payload_bytes={len(raw)} current_bytes={len(current)}")
            print(f"payload_sha256={sha(raw)}")
            print(f"current_sha256={sha(current)}")
            print("MATCH" if same else "DRIFT: payload differs from committed workflow")
        return 0 if same else 1

    if args.write_current:
        CURRENT.write_bytes(raw)
        print(f"wrote {CURRENT} ({len(raw)} bytes) from {len(parts)} parts")
        return 0

    if args.out:
        Path(args.out).write_bytes(raw)
        print(f"wrote {args.out} ({len(raw)} bytes) from {len(parts)} parts")
        return 0

    # Safe default: stdout only, no file modifications.
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
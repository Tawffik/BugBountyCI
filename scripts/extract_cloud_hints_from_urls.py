#!/usr/bin/env python3
"""Passive cloud hostname extraction from URL artifacts (Bug Bounty Hub one-liners).

Extracts S3 / GCS / Azure blob / Firebase hostnames from urls/*.txt and js files.
Does NOT call cloud APIs beyond what cloud_exposure_engine already does.
Writes live/cloud_url_hints.txt for the cloud engine / operator.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

PATTERNS = [
    ("s3", re.compile(r"(?i)(?:https?://)?([a-z0-9.\-]+\.s3[.\-][a-z0-9.\-]*\.amazonaws\.com)")),
    ("s3_uri", re.compile(r"(?i)s3://([a-z0-9.\-]+)")),
    ("gcs", re.compile(r"(?i)(?:https?://)?storage\.googleapis\.com/([a-z0-9.\-_]+)")),
    ("gcs_host", re.compile(r"(?i)([a-z0-9.\-]+)\.storage\.googleapis\.com")),
    ("azure", re.compile(r"(?i)([a-z0-9.\-]+)\.blob\.core\.windows\.net")),
    ("firebase", re.compile(r"(?i)([a-z0-9.\-]+)\.firebaseio\.com")),
    ("firebase_app", re.compile(r"(?i)([a-z0-9.\-]+)\.firebaseapp\.com")),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--cap", type=int, default=500)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    files = [
        "urls/all.txt", "urls/waymore.txt", "urls/wayback.txt", "urls/juicy.txt",
        "js/files.txt", "js/endpoints.txt", "js/secrets_high.txt",
    ]
    found: dict[str, set[str]] = {k: set() for k, _ in PATTERNS}
    for rel in files:
        p = rd / rel
        if not p.is_file():
            continue
        with p.open(encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i > 100_000:
                    break
                for kind, rx in PATTERNS:
                    for m in rx.finditer(line):
                        found[kind].add(m.group(1).strip().strip("/"))

    lines: list[str] = []
    by = {}
    for kind, vals in found.items():
        by[kind] = len(vals)
        for v in sorted(vals)[: args.cap]:
            lines.append(f"{kind}\t{v}")

    out = rd / "live" / "cloud_url_hints.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    # merge unique names into cloud_buckets seed file if empty-ish
    buckets = rd / "live" / "cloud_buckets.txt"
    existing = set()
    if buckets.is_file():
        existing = {ln.strip() for ln in buckets.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()}
    extra = []
    for kind, vals in found.items():
        if kind.startswith("firebase"):
            continue  # separate
        for v in vals:
            if v not in existing:
                extra.append(v)
                existing.add(v)
    if extra:
        with buckets.open("a", encoding="utf-8") as f:
            for v in extra[:200]:
                f.write(v + "\n")

    meta = {
        "schema": "bugbountyci.cloud_url_hints.v1",
        "by_provider": by,
        "hints_written": len(lines),
        "buckets_appended": min(len(extra), 200),
        "never_confirmed": True,
        "note": "Passive extraction only. Listing/access is cloud_exposure_engine responsibility.",
    }
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "cloud_url_hints.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

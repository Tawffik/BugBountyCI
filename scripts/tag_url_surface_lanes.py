#!/usr/bin/env python3
"""Tag present (live crawl) vs historical (archive) URL surfaces.

Bug Bounty Hub / community practice:
  Katana  → present attack surface
  Waymore/wayback/gau → historical attack surface

Do not merge them mentally as one list. This script writes explicit counts,
exclusive historical candidates worth review, and never claims vulns.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlparse

PRESENT_FILES = ("urls/katana.txt", "urls/hakrawler.txt", "urls/gospider.txt", "urls/html_extract.txt")
HISTORICAL_FILES = ("urls/waymore.txt", "urls/wayback.txt", "urls/wayback_js.txt", "urls/gau.txt", "urls/otx.txt", "urls/urlscan.txt")

INTERESTING = (
    "/admin", "/api/", "/upload", "/export", "/download", "/internal",
    "/.env", "/.git", "/backup", "/actuator", "/graphql", "/v1/", "/v2/",
    "wp-admin", "phpmyadmin", "/debug", "/staging", "/dev/",
)


def _load(path: Path, limit: int = 200_000) -> set[str]:
    if not path.is_file():
        return set()
    out: set[str] = set()
    with path.open(encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            s = line.strip()
            if s and not s.startswith("#"):
                out.add(s)
    return out


def _interesting(url: str) -> bool:
    low = url.lower()
    return any(x in low for x in INTERESTING)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)

    present: set[str] = set()
    historical: set[str] = set()
    present_sources = {}
    hist_sources = {}
    for rel in PRESENT_FILES:
        s = _load(rd / rel)
        present_sources[rel] = len(s)
        present |= s
    for rel in HISTORICAL_FILES:
        s = _load(rd / rel)
        hist_sources[rel] = len(s)
        historical |= s

    only_hist = historical - present
    only_present = present - historical
    both = present & historical

    hist_interesting = sorted(u for u in only_hist if _interesting(u))[:500]
    present_interesting = sorted(u for u in only_present if _interesting(u))[:500]

    out_dir = rd / "urls"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "surface_historical_only.txt").write_text(
        "\n".join(sorted(only_hist)[:20000]) + ("\n" if only_hist else ""), encoding="utf-8"
    )
    (out_dir / "surface_present_only.txt").write_text(
        "\n".join(sorted(only_present)[:20000]) + ("\n" if only_present else ""), encoding="utf-8"
    )
    (out_dir / "surface_historical_interesting.txt").write_text(
        "\n".join(hist_interesting) + ("\n" if hist_interesting else ""), encoding="utf-8"
    )

    meta = {
        "schema": "bugbountyci.url_surface_lanes.v1",
        "present_count": len(present),
        "historical_count": len(historical),
        "only_present": len(only_present),
        "only_historical": len(only_hist),
        "overlap": len(both),
        "present_sources": present_sources,
        "historical_sources": hist_sources,
        "historical_interesting_capped": len(hist_interesting),
        "present_interesting_capped": len(present_interesting),
        "operator_note": (
            "Katana/live crawl = present surface; waymore/wayback/gau = historical. "
            "Prioritize historical_interesting for forgotten admin/api/upload paths. "
            "Not vulnerabilities."
        ),
        "never_confirmed": True,
    }
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "url_surface_lanes.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    phase = {
        "schema": "bugbountyci.phase.v1",
        "phase": "url_surface_lanes",
        "status": "ok",
        "counts": {
            "present": len(present),
            "historical": len(historical),
            "only_historical": len(only_hist),
            "hist_interesting": len(hist_interesting),
        },
    }
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases" / "url_surface_lanes.json").write_text(json.dumps(phase, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

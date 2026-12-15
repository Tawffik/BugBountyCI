#!/usr/bin/env python3
"""Drop every hit that is the server's not-found page, whatever status it answered with.

The information-disclosure stage records a hit when a path answers 200/401/403. On an SPA
that is not enough: OWASP Juice Shop answered 200 with the same 9,984-byte shell for
/package.json.bak and /.git/config, and a report built on status codes called both exposures.

This runs the canary check (scripts/soft404.py) over the URLs already recorded, keeps the
ones whose body differs from the not-found page, and moves the rest into soft_404.txt with a
reason. A URL that cannot be reached is kept as "unreachable" - never silently dropped, and
never counted as clean.

  python3 scripts/filter_soft404.py --results-dir results/<ts> [--files a.txt b.txt ...]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soft404  # noqa: E402

DEFAULT_FILES = [
    "info_disclosure/git_exposure.txt",
    "info_disclosure/backup_files.txt",
    "info_disclosure/config_files.txt",
    "info_disclosure/dir_listing.txt",
]
URL_RE = re.compile(r"https?://[^\s\]\)]+")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Remove soft-404 hits from the recorded exposures.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--files", nargs="*", default=DEFAULT_FILES)
    ap.add_argument("--timeout", type=int, default=8)
    args = ap.parse_args(argv)

    sigs_by_origin: dict[str, list] = {}
    kept_total = dropped_total = unreachable_total = 0
    dropped_lines: list[str] = []
    report = {}

    for rel in args.files:
        path = os.path.join(args.results_dir, rel)
        if not os.path.isfile(path):
            continue
        kept, dropped, unreachable = [], [], []
        for line in open(path, encoding="utf-8"):
            m = URL_RE.search(line)
            if not m:
                kept.append(line)                      # not a URL row: leave it alone
                continue
            url = m.group(0)
            parts = urlsplit(url)
            origin = "%s://%s" % (parts.scheme, parts.netloc)
            if origin not in sigs_by_origin:
                sigs_by_origin[origin] = soft404.canaries(origin, timeout=args.timeout)
            sigs = sigs_by_origin[origin]
            if not sigs:
                unreachable.append(line)               # no canary: cannot judge, keep and say so
                continue
            verdict, row = soft404.classify(url, sigs, timeout=args.timeout)
            if verdict == "differs":
                kept.append(line)
            elif verdict == "soft-404":
                dropped.append("%s  [soft-404: %s %sb %s]" % (line.rstrip(), row.get("status"),
                                                               row.get("length"), row.get("ctype")))
            else:
                unreachable.append("%s  [unreachable: %s]" % (line.rstrip(), row.get("error", "")[:60]))
        if dropped or unreachable:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(kept + unreachable)
            dropped_lines.extend(dropped)
            kept_total += len(kept); dropped_total += len(dropped); unreachable_total += len(unreachable)
        report[rel] = {"kept": len(kept), "soft_404": len(dropped), "unreachable": len(unreachable)}

    out = os.path.join(args.results_dir, "info_disclosure", "soft_404.txt")
    if dropped_lines:
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "a", encoding="utf-8") as f:
            f.writelines(d + "\n" for d in dropped_lines)
    summary = os.path.join(args.results_dir, "info_disclosure", "soft404_summary.json")
    os.makedirs(os.path.dirname(summary), exist_ok=True)
    with open(summary, "w", encoding="utf-8") as f:
        json.dump({"kept": kept_total, "dropped_soft_404": dropped_total,
                   "unreachable": unreachable_total, "by_file": report}, f, indent=1)
    print("soft404: kept %d, dropped %d as the not-found page, %d unreachable (kept and named)"
          % (kept_total, dropped_total, unreachable_total))
    return 0


if __name__ == "__main__":
    sys.exit(main())

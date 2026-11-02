#!/usr/bin/env python3
"""Bounded katana on priority_high host roots; merge new URLs into all.txt."""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--host-cap", type=int, default=8)
    ap.add_argument("--depth", type=int, default=2)
    ap.add_argument("--per-host-timeout", type=int, default=40)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    pri = rd / "urls" / "priority_high.txt"
    if not pri.is_file() or not shutil.which("katana"):
        print("katana_priority skipped")
        return 0
    hosts: list[str] = []
    seen: set[str] = set()
    for line in pri.read_text(errors="replace").splitlines():
        u = line.strip()
        if not u:
            continue
        if "://" not in u:
            u = "https://" + u
        try:
            h = (urlparse(u).hostname or "").lower()
        except Exception:
            continue
        if not h or h in seen or IP_RE.match(h):
            continue
        seen.add(h)
        hosts.append(f"https://{h}/")
        if len(hosts) >= args.host_cap:
            break
    out = rd / "urls" / "katana_priority.txt"
    out.write_text("", encoding="utf-8")
    if not hosts:
        print("katana_priority no_hosts")
        return 0
    for u in hosts:
        try:
            r = subprocess.run(
                ["timeout", str(args.per_host_timeout), "katana", "-u", u, "-d", str(args.depth), "-silent", "-jc"],
                capture_output=True,
                text=True,
                timeout=args.per_host_timeout + 10,
                check=False,
            )
            with out.open("a", encoding="utf-8") as fh:
                for line in (r.stdout or "").splitlines():
                    if line.startswith("http"):
                        fh.write(line.strip() + "\n")
        except Exception:
            pass
    add: list[str] = []
    if out.stat().st_size > 0:
        allp = rd / "urls" / "all.txt"
        existing: set[str] = set()
        if allp.is_file():
            existing = {x.strip() for x in allp.read_text(errors="replace").splitlines() if x.strip()}
        add = [x.strip() for x in out.read_text(errors="replace").splitlines() if x.strip() and x.strip() not in existing]
        if add:
            with allp.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(add) + "\n")
    n = sum(1 for _ in out.open()) if out.is_file() else 0
    print(f"katana_priority urls={n} merged_new={len(add)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Fuzz hosts: in-scope hostnames only, priority_api first (naabu→nmap style feed).

#196 evidence: without scope, priority_api URLs injected vimeo.com/airtable.com and
inflated hosts_count to 1499 line-URLs. Discover paths → analyze unique in-scope hosts.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scope_host import host_in_scope, url_host  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", required=True, help="apex domain for scope gate")
    ap.add_argument("--cap", type=int, default=40)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    hosts: list[str] = []
    seen: set[str] = set()

    def add_url(u: str) -> None:
        h = url_host(u)
        if not h or h in seen:
            return
        if not host_in_scope(h, args.target):
            return
        seen.add(h)
        hosts.append(f"https://{h}/")

    for rel in (
        "urls/priority_api.txt",
        "urls/login_flows.txt",
        "urls/priority_high.txt",
        "live/hostname_targets.txt",
        "live/expensive_targets.txt",
        "live/scan_order.txt",
        "live/live.txt",
    ):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            add_url(line)
            if len(hosts) >= args.cap:
                break
        if len(hosts) >= args.cap:
            break

    Path(args.out).write_text("\n".join(hosts) + ("\n" if hosts else ""), encoding="utf-8")
    print(f"fuzz_hosts={len(hosts)} target={args.target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

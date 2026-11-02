#!/usr/bin/env python3
"""Fuzz hosts: priority_api / login / priority_high hostnames first (discover→analyze)."""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from urllib.parse import urlparse

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cap", type=int, default=40)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    hosts: list[str] = []
    seen: set[str] = set()

    def add_url(u: str) -> None:
        u = u.strip()
        if not u or u.startswith("#"):
            return
        if "://" not in u:
            u = "https://" + u
        try:
            p = urlparse(u)
            h = (p.hostname or "").lower()
        except Exception:
            return
        if not h or IP_RE.match(h) or h in seen:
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
    print(f"fuzz_hosts={len(hosts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

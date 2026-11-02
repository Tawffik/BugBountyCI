#!/usr/bin/env python3
"""Build prioritized HTTPS hostname list for Arjun (priority URLs first)."""
from __future__ import annotations

import argparse
import re
import sys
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

    def add(h: str | None) -> None:
        h = (h or "").lower().strip(".")
        if not h or h in seen or IP_RE.match(h):
            return
        seen.add(h)
        hosts.append(h)

    for name in ("priority_api.txt", "priority_high.txt", "login_flows.txt"):
        p = rd / "urls" / name
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines()[:8000]:
            u = line.strip()
            if not u:
                continue
            if "://" not in u:
                u = "https://" + u
            try:
                add(urlparse(u).hostname)
            except Exception:
                pass
            if len(hosts) >= args.cap:
                break
        if len(hosts) >= max(20, args.cap // 2):
            break

    for name in ("hostname_targets.txt", "expensive_targets.txt", "scan_order.txt"):
        p = rd / "live" / name
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            u = line.strip()
            if not u:
                continue
            if "://" not in u:
                u = "https://" + u
            try:
                add(urlparse(u).hostname)
            except Exception:
                pass
            if len(hosts) >= args.cap:
                break

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(f"https://{h}/" for h in hosts[: args.cap])
    out.write_text(body + ("\n" if body else ""), encoding="utf-8")
    print(f"arjun_seed hosts={len(hosts[: args.cap])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

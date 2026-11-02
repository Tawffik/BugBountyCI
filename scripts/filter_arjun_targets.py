#!/usr/bin/env python3
"""Dedupe host list → unique https://hostname[/] (cap). Shared by Arjun + info-disclosure."""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from urllib.parse import urlparse

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--cap", type=int, default=15)
    ap.add_argument("--no-trailing-slash", action="store_true")
    args = ap.parse_args()
    slash = "" if args.no_trailing_slash else "/"
    seen: set[str] = set()
    out: list[str] = []
    src = Path(args.src)
    if src.is_file():
        for line in src.read_text(errors="replace").splitlines():
            u = line.strip()
            if not u or u.startswith("#"):
                continue
            if "://" not in u:
                u = "https://" + u
            try:
                host = (urlparse(u).hostname or "").lower()
            except Exception:
                continue
            if not host or IP_RE.match(host) or host in seen:
                continue
            seen.add(host)
            out.append(f"https://{host}{slash}")
            if len(out) >= args.cap:
                break
    Path(args.dst).write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    print(f"https_hosts targets={len(out)} (cap={args.cap})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

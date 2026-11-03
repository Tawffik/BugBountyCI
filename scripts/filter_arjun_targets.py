#!/usr/bin/env python3
"""Dedupe host list → unique https://hostname[/] (cap). Shared by Arjun + info-disclosure.

P0: optional --target enforces pipeline.scope (fail-closed when target set).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import in_scope_host  # noqa: E402

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--cap", type=int, default=15)
    ap.add_argument("--no-trailing-slash", action="store_true")
    ap.add_argument("--target", default="", help="Authorized apex; empty = no host filter (legacy)")
    args = ap.parse_args()
    slash = "" if args.no_trailing_slash else "/"
    target = (args.target or "").strip()
    seen: set[str] = set()
    out: list[str] = []
    skipped_oos = 0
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
            if target and not in_scope_host(host, target):
                skipped_oos += 1
                continue
            seen.add(host)
            out.append(f"https://{host}{slash}")
            if len(out) >= args.cap:
                break
    Path(args.dst).write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    print(f"https_hosts targets={len(out)} (cap={args.cap} skipped_oos={skipped_oos} target={target or '-'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

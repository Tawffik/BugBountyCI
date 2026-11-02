#!/usr/bin/env python3
"""Harvest parameter names from priority_params / gf / params.txt when Arjun is down.

Writes targeted/passive_params.txt and optionally merges into arjun_params.txt
so Parameter Intelligence still gets param signal (LEAD only).
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]{0,64}$")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--cap", type=int, default=500)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    targeted = rd / "targeted"
    targeted.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    seen: set[str] = set()

    def add(n: str) -> None:
        n = n.strip()
        if not n or n in seen or not PARAM_RE.match(n):
            return
        seen.add(n)
        names.append(n)

    for rel in (
        "urls/priority_params.txt",
        "urls/params.txt",
        "urls/gf_categorized.txt",
        "urls/priority_api.txt",
    ):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines()[:30000]:
            u = line.strip()
            if not u:
                continue
            # strip gf tags
            if u.startswith("[") and "] " in u:
                u = u.split("] ", 1)[1]
            if "://" not in u and "=" not in u:
                add(u)
                continue
            if "://" not in u:
                u = "https://x/?" + u if "=" in u else u
            try:
                q = urlparse(u).query
            except Exception:
                continue
            for k in parse_qs(q, keep_blank_values=True):
                add(k)
            if len(names) >= args.cap:
                break
        if len(names) >= args.cap:
            break

    out = targeted / "passive_params.txt"
    out.write_text("\n".join(names[: args.cap]) + ("\n" if names else ""), encoding="utf-8")
    # merge into arjun_params if empty or thin
    arj = targeted / "arjun_params.txt"
    arj_n = 0
    if arj.is_file():
        arj_n = sum(1 for x in arj.read_text(errors="replace").splitlines() if x.strip())
    if arj_n < 5 and names:
        # format similar to arjun host tags for PI parser flexibility
        with arj.open("a", encoding="utf-8") as fh:
            for n in names[: args.cap]:
                fh.write(f"[passive] {n}\n")
    print(f"passive_params={len(names[:args.cap])} arjun_was={arj_n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Harvest parameter names from the URLs the run already collected, with the asset each one came from.

Two files, because a name and a request are different facts:

  targeted/passive_params.txt    one parameter name per line - the shape the scanner feeds already read
  targeted/passive_params.jsonl  one row per (url, parameter): {url, host, route, param, source_file}

And one rule this stage learned the hard way: it does not write into another stage's file. Until 2026-12-16 this script
appended `[passive] <name>` lines to `targeted/arjun_params.txt` whenever arjun's own output was thin, and the arjun
step then recorded `{"phase":"arjun","status":"OK","detail":"params=42"}` over a file arjun never wrote and two empty
arjun logs. A phase record that reports another stage's output as its own is worse than a missing record, because it is
trusted. The harvest now writes its own file and its own phase record, and arjun's record says what arjun did.
"""
from __future__ import annotations

import argparse
import json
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
    rows: list[dict] = []

    def add(n: str) -> None:
        n = n.strip()
        if not n or n in seen or not PARAM_RE.match(n):
            return
        seen.add(n)
        names.append(n)

    for rel in (
        "urls/priority_query_urls.txt",
        "urls/query_urls.txt",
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
                parts = urlparse(u)
                q = parts.query
            except Exception:
                continue
            for k in parse_qs(q, keep_blank_values=True):
                before = len(names)
                add(k)
                # One row per (url, parameter), so a parameter is never a name with no request behind it.
                if len(names) > before and len(rows) < args.cap:
                    rows.append({"url": u[:2000], "host": (parts.hostname or "").lower(),
                                 "route": (parts.path or "/")[:500], "param": k,
                                 "source_file": rel})
            if len(names) >= args.cap:
                break
        if len(names) >= args.cap:
            break

    out = targeted / "passive_params.txt"
    out.write_text("\n".join(names[: args.cap]) + ("\n" if names else ""), encoding="utf-8")
    rows_out = targeted / "passive_params.jsonl"
    rows_out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")

    # Its own phase record. It is not arjun, and it does not get to look like arjun.
    phases = rd / "meta" / "phases"
    phases.mkdir(parents=True, exist_ok=True)
    (phases / "passive_params.json").write_text(json.dumps({
        "phase": "passive_params",
        "status": "ok" if names else "empty",
        "detail": f"names={len(names[:args.cap])} rows={len(rows)} with_asset={sum(1 for r in rows if r['host'])}",
    }) + "\n", encoding="utf-8")

    print(f"passive_params={len(names[:args.cap])} rows={len(rows)} "
          f"with_asset={sum(1 for r in rows if r['host'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

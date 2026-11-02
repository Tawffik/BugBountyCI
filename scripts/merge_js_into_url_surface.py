#!/usr/bin/env python3
"""JS deep extract → refresh URL priority layers (discover JS paths → analyze priority)."""
from __future__ import annotations

import argparse
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

HOSTISH = re.compile(r"^https?://", re.I)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    rd = Path(args.results_dir)
    urls_dir = rd / "urls"
    urls_dir.mkdir(parents=True, exist_ok=True)
    base = f"https://{(args.target or '').strip().strip('.')}/"
    added = []
    for rel in ("js/api_endpoints.txt", "js/swagger.txt", "js/graphql.txt", "js/admin.txt"):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            u = line.strip()
            if not u or u.startswith("#"):
                continue
            if u.startswith("[") and "] " in u:
                u = u.split("] ", 1)[1].strip()
            if not HOSTISH.match(u):
                if u.startswith("/"):
                    u = urljoin(base, u.lstrip("/"))
                else:
                    u = urljoin(base, u)
            try:
                host = (urlparse(u).hostname or "").lower()
            except Exception:
                continue
            td = (args.target or "").lower().strip(".")
            if td and host and not (host == td or host.endswith("." + td)):
                continue
            added.append(u)
    added = list(dict.fromkeys(added))
    out = urls_dir / "js_derived_urls.txt"
    out.write_text("\n".join(added) + ("\n" if added else ""), encoding="utf-8")
    allp = urls_dir / "all.txt"
    if added:
        existing = set()
        if allp.is_file():
            existing = {x.strip() for x in allp.read_text(errors="replace").splitlines() if x.strip()}
        new = [u for u in added if u not in existing]
        if new:
            with allp.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(new) + "\n")
    print(f"js_derived_urls={len(added)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

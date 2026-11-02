#!/usr/bin/env python3
"""Same-run absorb of tls_sans hostnames: optional httpx probe, merge live lists.

Runs after port_scan/tls_san and before URL collection so certificate names
participate in this run's URL/JS surface (capped, soft-fail).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DEFAULT_CAP = int(os.environ.get("TLS_ABSORB_HOST_CAP") or "15")
DEFAULT_TIMEOUT = int(os.environ.get("TLS_ABSORB_TIMEOUT_SEC") or "90")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--cap", type=int, default=DEFAULT_CAP)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    live = rd / "live"
    live.mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    sans = rd / "subdomains" / "tls_sans.txt"
    hosts: list[str] = []
    seen: set[str] = set()
    td = (args.target or "").lower().strip(".")
    if sans.is_file():
        for line in sans.read_text(errors="replace").splitlines():
            h = line.strip().lower().rstrip(".")
            if not h or h in seen or IP_RE.match(h):
                continue
            if td and not (h == td or h.endswith("." + td)):
                continue
            seen.add(h)
            hosts.append(h)
            if len(hosts) >= args.cap:
                break
    # already in live?
    existing_hosts: set[str] = set()
    for rel in ("live.txt", "hostname_targets.txt"):
        p = live / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            u = line.strip()
            if not u:
                continue
            if "://" not in u:
                u = "https://" + u
            try:
                hh = (urlparse(u).hostname or "").lower()
            except Exception:
                continue
            if hh:
                existing_hosts.add(hh)
    new_hosts = [h for h in hosts if h not in existing_hosts]
    probed: list[str] = []
    mode = "empty"
    t0 = time.time()
    if not new_hosts:
        mode = "nothing_new"
    elif not shutil.which("httpx"):
        mode = "httpx_missing_append_only"
        for h in new_hosts:
            probed.append(f"https://{h}/")
    else:
        mode = "httpx"
        budget = DEFAULT_TIMEOUT
        for h in new_hosts:
            if time.time() - t0 > budget:
                mode = "httpx_partial"
                break
            url = f"https://{h}/"
            try:
                r = subprocess.run(
                    [
                        "httpx",
                        "-u",
                        url,
                        "-silent",
                        "-status-code",
                        "-timeout",
                        "8",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if (r.stdout or "").strip():
                    probed.append(url)
                else:
                    # still keep as candidate root for passive URL tools
                    probed.append(url)
            except Exception:
                probed.append(url)
    # merge
    merged = 0
    if probed:
        for rel in ("live.txt", "hostname_targets.txt"):
            p = live / rel
            lines = []
            if p.is_file():
                lines = [x.strip() for x in p.read_text(errors="replace").splitlines() if x.strip()]
            have = set(lines)
            for u in probed:
                if u not in have:
                    lines.append(u)
                    have.add(u)
                    merged += 1
            p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    summary = {
        "schema": "bugbountyci.tls_absorb_summary.v1",
        "mode": mode,
        "sans_hosts": len(hosts),
        "new_hosts": len(new_hosts),
        "probed_or_seeded": len(probed),
        "merged_lines": merged,
        "note": "Same-run absorb of certificate hostnames into live/hostname_targets — LEAD only",
    }
    (rd / "meta" / "tls_absorb_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (rd / "meta" / "phases" / "tls_absorb.json").write_text(
        json.dumps({"phase": "tls_absorb", "status": "ok" if probed else "EMPTY", "detail": mode}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

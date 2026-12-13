#!/usr/bin/env python3
"""httpx-like status on in-scope priority hosts → blocked_surface (discover→AC).

#196: tech.json had only 404 rows → blocked_surface empty while admin.* exists in priority_api.
Cap 30 hosts, LEAD only.
"""
from __future__ import annotations

import os

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
import sys
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
try:
    from pipeline.scope import in_scope_host, resolve_target_domain
except Exception:
    in_scope_host = None  # type: ignore
    resolve_target_domain = None  # type: ignore

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scope_host import host_in_scope, url_host  # noqa: E402
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scope_guard  # noqa: E402


def status_of(url: str) -> int | None:
    req = urllib.request.Request(
        url,
        method="GET",
        headers=scope_guard.headers_or_exit(url, {}),
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return getattr(resp, "status", None) or resp.getcode()
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--cap", type=int, default=30)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    live = rd / "live"
    live.mkdir(parents=True, exist_ok=True)
    hosts: list[str] = []
    seen: set[str] = set()
    for rel in (
        "urls/priority_api.txt",
        "urls/login_flows.txt",
        "live/hostname_targets.txt",
    ):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(errors="replace").splitlines():
            h = url_host(line)
            if not h or h in seen or not host_in_scope(h, args.target):
                continue
            seen.add(h)
            hosts.append(h)
            if len(hosts) >= args.cap:
                break
        if len(hosts) >= args.cap:
            break

    blocked_path = live / "blocked_surface.jsonl"
    existing = set()
    if blocked_path.is_file():
        for line in blocked_path.read_text(errors="replace").splitlines():
            try:
                existing.add(json.loads(line).get("url"))
            except Exception:
                pass

    # Scope: only probe in-scope hosts
    if in_scope_host and resolve_target_domain:
        target = resolve_target_domain(str(rd)) or (os.environ.get("TARGET") or "").strip() or None
        if target:
            hosts = [h for h in hosts if in_scope_host(h, target, fail_closed=True)]

    new_rows = []
    for h in hosts:
        url = f"https://{h}/"
        st = status_of(url)
        if st is None:
            continue
        if st not in (401, 403):
            continue
        if url in existing:
            continue
        row = {
            "url": url,
            "status": st,
            "source": "probe_priority_host_status",
            "disposition": "BLOCKED_SURFACE",
        }
        new_rows.append(row)

    if new_rows:
        with blocked_path.open("a", encoding="utf-8") as fh:
            for r in new_rows:
                fh.write(json.dumps(r) + "\n")
    summary = {
        "schema": "bugbountyci.priority_host_status.v1",
        "hosts_probed": len(hosts),
        "blocked_added": len(new_rows),
    }
    (live / "priority_host_status_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

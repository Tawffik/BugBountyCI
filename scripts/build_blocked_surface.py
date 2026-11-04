#!/usr/bin/env python3
"""Live probe (httpx) → blocked surface for Access-Control (naabu→nmap pattern).

Discover: status codes on live hosts.
Analyze: keep 401/403 as candidates for mutation testing (LEAD only).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
try:
    from pipeline.scope import filter_urls_in_scope, resolve_target_domain
except Exception:  # pragma: no cover
    filter_urls_in_scope = None  # type: ignore
    resolve_target_domain = None  # type: ignore

BLOCKED = {401, 403}


def iter_json_rows(path: Path):
    if not path.is_file() or path.stat().st_size == 0:
        return
    text = path.read_text(errors="replace")
    # NDJSON or concatenated JSON objects / array
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            yield obj
        elif isinstance(obj, list):
            for x in obj:
                if isinstance(x, dict):
                    yield x
    # try whole file array
    try:
        whole = json.loads(text)
        if isinstance(whole, list):
            for x in whole:
                if isinstance(x, dict):
                    yield x
        elif isinstance(whole, dict):
            yield whole
    except json.JSONDecodeError:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    live = rd / "live"
    live.mkdir(parents=True, exist_ok=True)
    out = live / "blocked_surface.jsonl"
    rows = []
    seen = set()
    for src in ("tech.json", "live.json", "httpx.json"):
        for obj in iter_json_rows(live / src):
            url = obj.get("url") or obj.get("input") or ""
            if not url:
                continue
            sc = obj.get("status_code") or obj.get("status-code") or obj.get("status")
            try:
                sc_i = int(sc)
            except (TypeError, ValueError):
                continue
            if sc_i not in BLOCKED:
                continue
            key = (url, sc_i)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "url": url,
                    "status": sc_i,
                    "title": obj.get("title") or "",
                    "webserver": obj.get("webserver") or obj.get("server") or "",
                    "source": f"live/{src}",
                    "disposition": "BLOCKED_SURFACE",
                }
            )
            if len(rows) >= 80:
                break
        if len(rows) >= 80:
            break
    # P0 R2: scope filter BEFORE write (fail-closed if no target)
    target = None
    if resolve_target_domain:
        target = resolve_target_domain(str(rd)) or (os.environ.get("TARGET") or "").strip() or None
    if not target:
        if rows:
            print("[blocked_surface] no TARGET — fail-closed, writing 0 rows")
        rows = []
    elif filter_urls_in_scope:
        rows, rejected = filter_urls_in_scope(rows, target_domain=target, url_keys=("url",))
        if rejected:
            meta = rd / "meta"
            meta.mkdir(parents=True, exist_ok=True)
            with (meta / "scope_rejections.jsonl").open("a", encoding="utf-8") as rf:
                for row in rejected:
                    rf.write(json.dumps({**row, "producer": "build_blocked_surface"}, ensure_ascii=False) + "\n")
            print(f"[blocked_surface] dropped {len(rejected)} out-of-scope row(s)")

    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    summary = {"schema": "bugbountyci.blocked_surface.v1", "count": len(rows)}
    (live / "blocked_surface_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

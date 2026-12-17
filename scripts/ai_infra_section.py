#!/usr/bin/env python3
"""ai_infra_section - the endpoints section, written so a heading cannot assert what the statuses do not support.

On run 49923903214 `ai_infra/summary.md` headed ten URLs "## Live AI Endpoints". Five were the same 151-byte 401 and
five the same 263-byte 403, all with `Cloudflare Bot Management` in the tech list: two host-level answers, no
path-level evidence at all. The heading asserted a section the rows did not support, and the status that would have
said so was dropped upstream (`endpoints_live.txt` keeps only URLs whose status is 200, 401 or 403).

The rule this file implements: a row is evidence about a path only when its (status, content_length) is not shared
with other paths on the same host. A shared pair is one host-level answer and prints once, saying how many paths it
stands for, because a reader who sees one line where there were five has been told less than the truth.

    python3 scripts/ai_infra_section.py --results-dir results/123-4        # the section, as markdown

Exit: 0 wrote the section (an empty one says so), 1 endpoints.json is unreadable or absent.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable, List, Optional

HEADING = "## AI Endpoints Probed"


def load(path: Path) -> Optional[List[dict]]:
    if not path.is_file():
        return None
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _host(row: dict) -> str:
    url = str(row.get("url") or row.get("input") or "")
    if "://" in url:
        return url.split("://", 1)[1].split("/", 1)[0].lower()
    return str(row.get("host") or "unstated").lower()


def _tech(row: dict) -> str:
    tech = row.get("tech") or []
    if isinstance(tech, str):
        tech = [tech]
    keep = [t for t in tech if "bot" in str(t).lower() or "cloudflare" in str(t).lower()]
    return ", ".join(str(t) for t in (keep or []))[:80]


def section(rows: Iterable[dict]) -> List[str]:
    rows = list(rows)
    lines = [HEADING, ""]
    if not rows:
        lines.append("none: no endpoint answered")
        return lines
    groups = defaultdict(list)
    for row in rows:
        groups[(_host(row), str(row.get("status_code") or "?"), str(row.get("content_length") or "?"))].append(row)
    for (host, status, length), members in sorted(groups.items()):
        tech = _tech(members[0])
        tail = f", {tech}" if tech else ""
        if len(members) > 1:
            paths = sorted({str(m.get("path") or m.get("url") or "") for m in members})
            lines.append(f"- `{host}`: {len(paths)} paths returned the same {status} ({length} bytes{tail}) - "
                         f"one host-level answer, not {len(paths)} endpoints")
        else:
            row = members[0]
            lines.append(f"- [{status}] {row.get('url') or row.get('input')} | {length} bytes{tail} - "
                         f"evidence about this path")
    return lines


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Write the ai_infra endpoints section from endpoints.json.")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(list(argv) if argv is not None else None)
    path = Path(a.results_dir) / "ai_infra" / "endpoints.json"
    rows = load(path)
    if rows is None:
        print(f"ai_infra_section: {path} is not there, so there is no endpoint section to write", file=sys.stderr)
        return 1
    lines = section(rows)
    if a.json:
        print(json.dumps({"rows": len(rows), "lines": lines}))
    else:
        print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())

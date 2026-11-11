#!/usr/bin/env python3
"""Build AUTH_HANDOFF — operator pack after content/config leads.

Turns fuel content leads + extracted config/API URLs into a short, ordered
manual/agent checklist. Never marks anything CONFIRMED. Does not perform login.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _jsonl(path: Path, limit: int = 50) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict):
            rows.append(o)
        if len(rows) >= limit:
            break
    return rows


def _lines(path: Path, limit: int = 40) -> list[str]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s:
            out.append(s.split()[0])
        if len(out) >= limit:
            break
    return out


def build(rd: Path, target: str) -> dict[str, Any]:
    fuel = rd / "fuel"
    leads = _jsonl(fuel / "content_leads.jsonl", 40)
    apis = _jsonl(fuel / "config_apis.jsonl", 40)
    blocked = _lines(fuel / "403.txt", 30)

    # Group APIs by host
    by_host: dict[str, list[str]] = {}
    for row in apis:
        u = str(row.get("url") or "")
        try:
            host = urlparse(u).netloc
        except Exception:
            host = ""
        if not host:
            continue
        by_host.setdefault(host, [])
        if u not in by_host[host]:
            by_host[host].append(u)

    in_scope_apis = [a for a in apis if a.get("in_target_scope")]
    out_of_scope_apis = [a for a in apis if a.get("in_target_scope") is False]

    report: dict[str, Any] = {
        "schema": "bugbountyci.auth_handoff.v1",
        "target": target,
        "content_lead_count": len(leads),
        "config_api_count": len(apis),
        "blocked_403_count": len(blocked),
        "in_scope_api_count": len(in_scope_apis),
        "out_of_scope_api_count": len(out_of_scope_apis),
        "never_confirmed": True,
        "note": "Checklist only — perform tests only within program scope and authorized accounts.",
        "content_leads": leads[:20],
        "config_apis": apis[:30],
        "blocked_sample": blocked[:15],
        "hosts": {h: urls[:10] for h, urls in list(by_host.items())[:20]},
    }

    triage = rd / "triage"
    meta = rd / "meta"
    triage.mkdir(parents=True, exist_ok=True)
    meta.mkdir(parents=True, exist_ok=True)

    lines = [
        "# AUTH_HANDOFF — after LEAD, before claiming impact",
        "",
        f"**Target:** `{target}`",
        f"**Content leads:** {len(leads)} · **Config/API URLs extracted:** {len(apis)} · **403 fuel:** {len(blocked)}",
        "",
        "_Nothing here is CONFIRMED. Use only in-scope hosts and authorized test accounts._",
        "",
        "## 1) Content leads to open first",
        "",
    ]
    if not leads:
        lines.append("- _(none this run — no CONTENT_LEAD in fuel)_")
    for row in leads[:15]:
        lines.append(f"- `{row.get('url')}` — {row.get('disposition')} (source: {row.get('source')})")
        sn = (row.get("snippet") or "").strip()
        if sn:
            lines.append(f"  - snippet: `{sn[:160]}`")

    lines += ["", "## 2) Extracted IdP / API map", ""]
    if not apis:
        lines.append("- _(no URLs extracted from config-like bodies)_")
    else:
        lines.append("| URL | from | in_target_scope |")
        lines.append("|-----|------|-----------------|")
        for row in apis[:25]:
            lines.append(
                f"| `{row.get('url')}` | `{row.get('from')}` | `{row.get('in_target_scope')}` |"
            )

    lines += [
        "",
        "## 3) Suggested operator sequence",
        "",
        "1. Confirm program scope for every host in the table (especially third-party IdP/API).",
        "2. Open each **in-scope** content lead in a browser; save responses.",
        "3. For SPA `config.json`-style leads: note `clientId`, realm, token/authorize URLs.",
        "4. With **your** authorized account only: complete normal login, then capture API calls to backends listed above.",
        "5. On in-scope APIs that returned **401** in recon (`fuel/403.txt`): re-test **with session** for IDOR/authz (two accounts if policy allows).",
        "6. Do **not** report public frontend config alone as critical unless impact is proven.",
        "",
        "## 4) 403/401 fuel sample (session-worthy paths)",
        "",
    ]
    if not blocked:
        lines.append("- _(empty)_")
    for u in blocked[:15]:
        lines.append(f"- `{u}`")

    lines += [
        "",
        "## Files",
        "",
        "- `fuel/OPERATOR.md`",
        "- `fuel/content_leads.jsonl`",
        "- `fuel/config_apis.jsonl`",
        "- `fuel/403.txt`",
        "- `triage/EASY_WINS.md`",
        "",
    ]

    (triage / "AUTH_HANDOFF.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (meta / "auth_handoff.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "content_leads": len(leads),
                "config_apis": len(apis),
                "blocked": len(blocked),
                "out": str(triage / "AUTH_HANDOFF.md"),
            }
        )
    )
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    build(Path(args.results_dir), args.target.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

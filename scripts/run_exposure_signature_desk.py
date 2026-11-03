#!/usr/bin/env python3
"""Exposure Signature Desk — unify CONTENT_SUPPORTED leads for the operator.

Consumes existing probe artifacts + body classifier. Does not run bulk scanners.
Never emits CONFIRMED. Writes:
  triage/EXPOSURE_SIGNATURES.md
  triage/EXPOSURE_DESK.jsonl
  meta/exposure_desk.json

Designed to feed Easy-Wins (signature lane first).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from classify_info_disclosure_body import (  # noqa: E402
    classify_fixed_path_body,
    _path_family,
)

SCHEMA = "bugbountyci.exposure_desk.v1"
CAP_ITEMS = 80


def _lines(path: Path, limit: int = 20000) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s:
                    out.append(s)
                if len(out) >= limit:
                    break
    except OSError:
        return []
    return out


def _jsonl(path: Path, limit: int = 500) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.is_file():
        return rows
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    rows.append(rec)
                if len(rows) >= limit:
                    break
    except OSError:
        pass
    return rows


def _load_rules(repo_root: Path) -> list[dict[str, Any]]:
    p = repo_root / "config" / "exposure_rules.json"
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        rules = data.get("rules") if isinstance(data, dict) else None
        return rules if isinstance(rules, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _impact_for_family(family: str, rules: list[dict[str, Any]]) -> str:
    for r in rules:
        if r.get("family") == family:
            return str(r.get("impact_hint") or "none")
    defaults = {
        "git_head": "source",
        "git_config": "source",
        "env": "credentials",
        "aws": "credentials",
        "backup": "source",
        "swagger": "api_map",
        "actuator_env": "credentials",
        "source_map": "source",
        "dir_listing": "none",
        "config": "none",
    }
    return defaults.get(family, "none")


def _report_ready(disposition: str, impact: str) -> bool:
    return disposition == "CONTENT_SUPPORTED" and impact in (
        "credentials",
        "source",
        "pii",
        "api_map",
    )


def _from_derived(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rel in (
        "info_disclosure/derived_probes.jsonl",
        "info_disclosure/probe_results.jsonl",
        "info_disclosure/body_classified.jsonl",
    ):
        for row in _jsonl(rd / rel, limit=400):
            disp = str(row.get("disposition") or "")
            url = str(row.get("url") or row.get("target") or row.get("path") or "")
            if not url:
                continue
            body = row.get("body_sample") or row.get("body") or row.get("snippet")
            family = str(row.get("family") or row.get("expected_family") or "")
            if not family and url:
                family = _path_family(urlparse(url).path or url)
            if body and not disp:
                cls = classify_fixed_path_body(url, str(body)[:8192])
                disp = str(cls.get("disposition") or "")
                family = str(cls.get("expected_family") or family)
                reasons = list(cls.get("reasons") or [])
            else:
                reasons = list(row.get("reasons") or [])
            if disp != "CONTENT_SUPPORTED":
                continue
            impact = _impact_for_family(family, rules)
            items.append(
                {
                    "url": url,
                    "family": family,
                    "disposition": disp,
                    "impact_hint": impact,
                    "report_ready": _report_ready(disp, impact),
                    "reasons": reasons[:12],
                    "source": rel,
                    "never_confirmed": True,
                }
            )
    return items


def _from_path_lists(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Path-only hits remain PATH_LEAD (low confidence) — still listed separately."""
    idir = rd / "info_disclosure"
    mapping = {
        "git_exposure.txt": "git_head",
        "backup_first_party.txt": "backup",
        "config_files.txt": "config",
        "dir_listing.txt": "dir_listing",
    }
    items: list[dict[str, Any]] = []
    for fname, family in mapping.items():
        for u in _lines(idir / fname, limit=40):
            impact = _impact_for_family(family, rules)
            items.append(
                {
                    "url": u,
                    "family": family,
                    "disposition": "PATH_LEAD",
                    "impact_hint": impact,
                    "report_ready": False,
                    "reasons": ["path_list_only_no_body"],
                    "source": f"info_disclosure/{fname}",
                    "never_confirmed": True,
                }
            )
    return items


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    # Prefer CONTENT_SUPPORTED over PATH_LEAD for same URL
    items_sorted = sorted(
        items,
        key=lambda x: (0 if x.get("disposition") == "CONTENT_SUPPORTED" else 1, x.get("url") or ""),
    )
    for it in items_sorted:
        key = (it.get("url") or "").rstrip("/")
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def build(rd: Path, repo_root: Path) -> dict[str, Any]:
    rules = _load_rules(repo_root)
    items = _dedupe(_from_derived(rd, rules) + _from_path_lists(rd, rules))
    sig = [i for i in items if i.get("disposition") == "CONTENT_SUPPORTED"]
    path_only = [i for i in items if i.get("disposition") == "PATH_LEAD"]
    ready = [i for i in sig if i.get("report_ready")]
    by_family: dict[str, int] = {}
    for i in items:
        f = str(i.get("family") or "?")
        by_family[f] = by_family.get(f, 0) + 1
    return {
        "schema": SCHEMA,
        "status": "OK",
        "counts": {
            "signature_match": len(sig),
            "path_lead": len(path_only),
            "report_ready_hint": len(ready),
            "total": len(items),
        },
        "by_family": by_family,
        "items": items[:CAP_ITEMS],
        "signature_items": sig[:CAP_ITEMS],
        "note": (
            "SIGNATURE = CONTENT_SUPPORTED body structure. "
            "Never CONFIRMED. Open report_ready_hint first."
        ),
    }


def render_md(report: dict[str, Any]) -> str:
    lines = [
        "# EXPOSURE_SIGNATURES — Tips-style signature desk",
        "",
        report.get("note") or "",
        "",
        f"- **signature_match (CONTENT_SUPPORTED):** {report.get('counts', {}).get('signature_match', 0)}",
        f"- **path_lead (no body):** {report.get('counts', {}).get('path_lead', 0)}",
        f"- **report_ready_hint:** {report.get('counts', {}).get('report_ready_hint', 0)}",
        "",
        "## Signature matches (open first)",
        "",
    ]
    sig = report.get("signature_items") or []
    if not sig:
        lines.append("_None this run — empty is valid on hardened targets._")
        lines.append("")
    for it in sig[:40]:
        lines.append(
            f"- `{it.get('url')}` — **{it.get('family')}** / impact=`{it.get('impact_hint')}` "
            f"/ report_ready={it.get('report_ready')}"
        )
        if it.get("reasons"):
            lines.append(f"  - reasons: {', '.join(str(x) for x in it['reasons'][:6])}")
        lines.append(f"  - source: `{it.get('source')}`")
    lines += [
        "",
        "## Next",
        "",
        "1. `triage/EASY_WINS.md` (includes this desk)",
        "2. `triage/DISCLOSURE_DESK.md`",
        "3. `triage/SECRETS_REVIEW.md`",
        "4. Hunter queue only after easy wins",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Exposure Signature Desk from artifacts")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument(
        "--repo-root",
        default="",
        help="Repo root for config/exposure_rules.json (default: parent of scripts/)",
    )
    args = ap.parse_args()
    rd = Path(args.results_dir)
    repo_root = Path(args.repo_root) if args.repo_root else _ROOT.parent
    triage = rd / "triage"
    meta = rd / "meta"
    triage.mkdir(parents=True, exist_ok=True)
    meta.mkdir(parents=True, exist_ok=True)

    if not rd.is_dir():
        report = {
            "schema": SCHEMA,
            "status": "NOT_RUN",
            "counts": {"signature_match": 0, "path_lead": 0, "report_ready_hint": 0, "total": 0},
            "items": [],
            "signature_items": [],
            "note": "results_dir missing",
        }
    else:
        report = build(rd, repo_root)

    (meta / "exposure_desk.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (triage / "EXPOSURE_SIGNATURES.md").write_text(render_md(report), encoding="utf-8")

    jsonl_path = triage / "EXPOSURE_DESK.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for it in report.get("items") or []:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")

    phase = {
        "schema": "bugbountyci.phase.v1",
        "phase": "exposure_signature_desk",
        "status": "ok" if report.get("status") == "OK" else "not_run",
        "counts": report.get("counts") or {},
    }
    (meta / "phases").mkdir(parents=True, exist_ok=True)
    (meta / "phases" / "exposure_signature_desk.json").write_text(
        json.dumps(phase, indent=2) + "\n", encoding="utf-8"
    )

    print(
        json.dumps(
            {
                "ok": True,
                "signature_match": report.get("counts", {}).get("signature_match", 0),
                "path_lead": report.get("counts", {}).get("path_lead", 0),
                "report_ready_hint": report.get("counts", {}).get("report_ready_hint", 0),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

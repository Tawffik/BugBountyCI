#!/usr/bin/env python3
"""Exposure Signature Desk — cross-stage Tips-style signature rollup.

Consumes artifacts from recon / JS / info-disclosure / archive / GitHub / historical
without running bulk scanners. Re-applies body classifier where a sample exists.

Never emits CONFIRMED. Writes:
  triage/EXPOSURE_SIGNATURES.md
  triage/EXPOSURE_DESK.jsonl
  meta/exposure_desk.json
  meta/phases/exposure_signature_desk.json

Feeds Easy-Wins (exposure_signature lane) via meta/exposure_desk.json.
"""
from __future__ import annotations

import argparse
import json
import re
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
CAP_ITEMS = 100
CAP_PER_SOURCE = 60

_SENS_URL = re.compile(
    r"(\.env|\.git|/backup|\.bak|\.sql|\.map(\?|$)|swagger|openapi|api-docs|"
    r"actuator/env|docker-compose|kubeconfig|\.aws/credentials)",
    re.I,
)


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


def _jsonl(path: Path, limit: int = 800) -> list[dict[str, Any]]:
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


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        j = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return j if isinstance(j, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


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
        "js_secret": "credentials",
        "github": "credentials",
        "archive": "source",
        "historical": "source",
        "priority_url": "none",
        "cloud": "none",
    }
    return defaults.get(family, "none")


def _report_ready(disposition: str, impact: str) -> bool:
    return disposition == "CONTENT_SUPPORTED" and impact in (
        "credentials",
        "source",
        "pii",
        "api_map",
    )


def _item(
    *,
    url: str,
    family: str,
    disposition: str,
    impact: str,
    reasons: list[str],
    source: str,
    stage: str,
) -> dict[str, Any]:
    return {
        "url": url,
        "family": family,
        "disposition": disposition,
        "impact_hint": impact,
        "report_ready": _report_ready(disposition, impact),
        "reasons": reasons[:12],
        "source": source,
        "stage": stage,
        "never_confirmed": True,
    }


def _classify_row(
    url: str,
    body: str | None,
    family_hint: str,
    rules: list[dict[str, Any]],
    source: str,
    stage: str,
    content_type: str | None = None,
    status_code: int | None = None,
) -> dict[str, Any] | None:
    if not url:
        return None
    path = urlparse(url).path or url
    family = family_hint or _path_family(path)
    if body:
        cls = classify_fixed_path_body(
            path if path.startswith("/") else url,
            str(body)[:8192],
            status_code=status_code,
            content_type=content_type,
        )
        disp = str(cls.get("disposition") or "INCONCLUSIVE")
        family = str(cls.get("expected_family") or family)
        reasons = list(cls.get("reasons") or [])
    else:
        disp = "PATH_LEAD"
        reasons = ["no_body_sample"]
    impact = _impact_for_family(family, rules)
    # Only keep signature matches and bounded path leads (not every SPA noise)
    if disp in (
        "SPA_CATCHALL",
        "WAF_CHALLENGE",
        "AUTH_WALL",
        "GENERIC_NOISE",
        "EMPTY_BODY",
        "MALFORMED",
        "PLACEHOLDER_ONLY",
    ):
        return None
    if disp not in ("CONTENT_SUPPORTED", "PATH_LEAD", "INCONCLUSIVE"):
        return None
    # Drop pure INCONCLUSIVE without body from desk (noise)
    if disp == "INCONCLUSIVE" and not body:
        return None
    if disp == "INCONCLUSIVE":
        # keep as path-ish weak signal only if sensitive path
        if not _SENS_URL.search(url):
            return None
        disp = "PATH_LEAD"
        reasons = reasons + ["downgraded_inconclusive_sensitive_path"]
    return _item(
        url=url,
        family=family,
        disposition=disp,
        impact=impact,
        reasons=reasons,
        source=source,
        stage=stage,
    )


def _from_probe_jsonl(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    sources = (
        ("info_disclosure/derived_probes.jsonl", "derived_disclosure"),
        ("info_disclosure/probe_results.jsonl", "info_disclosure_probe"),
        ("info_disclosure/body_classified.jsonl", "body_classified"),
        ("info_disclosure/archive_sensitive_probes.jsonl", "archive_sensitive"),
        ("info_disclosure/historical_validations.jsonl", "historical_validation"),
    )
    for rel, stage in sources:
        for row in _jsonl(rd / rel, limit=CAP_PER_SOURCE * 2):
            url = str(row.get("url") or row.get("target") or row.get("live_url") or "")
            if not url and row.get("path") and row.get("host"):
                url = str(row.get("host")).rstrip("/") + str(row.get("path"))
            body = row.get("body") or row.get("body_sample") or row.get("snippet") or row.get("body_preview")
            if body is not None:
                body = str(body)
            # Prefer existing CONTENT_SUPPORTED if already classified without body re-read
            prior = str(row.get("disposition") or "")
            family = str(row.get("family") or row.get("expected_family") or row.get("kind") or "")
            if family == "source_map":
                family = "source_map"
            if prior == "CONTENT_SUPPORTED" and not body:
                impact = _impact_for_family(family or "unknown", rules)
                items.append(
                    _item(
                        url=url or str(row.get("path") or ""),
                        family=family or "unknown",
                        disposition="CONTENT_SUPPORTED",
                        impact=impact,
                        reasons=list(row.get("reasons") or ["prior_content_supported"]),
                        source=rel,
                        stage=stage,
                    )
                )
                continue
            # Archive CONTENT_LEAD → reclassify with snippet
            if prior in ("CONTENT_LEAD",) and body:
                it = _classify_row(
                    url,
                    body,
                    family,
                    rules,
                    rel,
                    stage,
                    content_type=str(row.get("content_type") or "") or None,
                    status_code=row.get("status") or row.get("status_code"),
                )
                if it:
                    items.append(it)
                continue
            if prior in ("SPA_CATCHALL", "WAF_CHALLENGE", "AUTH_WALL", "EMPTY", "EMPTY_BODY"):
                continue
            it = _classify_row(
                url,
                body,
                family,
                rules,
                rel,
                stage,
                content_type=str(row.get("content_type") or "") or None,
                status_code=row.get("status") or row.get("status_code"),
            )
            if it:
                items.append(it)
    return items


def _from_path_lists(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    idir = rd / "info_disclosure"
    mapping = {
        "git_exposure.txt": ("git_head", "info_disclosure"),
        "backup_first_party.txt": ("backup", "info_disclosure"),
        "backup_files.txt": ("backup", "info_disclosure"),
        "config_files.txt": ("config", "info_disclosure"),
        "dir_listing.txt": ("dir_listing", "info_disclosure"),
    }
    items: list[dict[str, Any]] = []
    # Prefer first-party backups when present
    if (idir / "backup_first_party.txt").is_file() and (idir / "backup_first_party.txt").stat().st_size > 0:
        mapping.pop("backup_files.txt", None)
    for fname, (family, stage) in mapping.items():
        for u in _lines(idir / fname, limit=CAP_PER_SOURCE):
            # Strip tags like [GIT-EXPOSURE] host/path
            raw = u
            if "http" in u:
                idx = u.find("http")
                raw = u[idx:].split()[0]
            elif u.startswith("["):
                parts = u.split("]", 1)
                raw = parts[1].strip().split()[0] if len(parts) > 1 else u
            impact = _impact_for_family(family, rules)
            items.append(
                _item(
                    url=raw,
                    family=family,
                    disposition="PATH_LEAD",
                    impact=impact,
                    reasons=["path_list_only_no_body"],
                    source=f"info_disclosure/{fname}",
                    stage=stage,
                )
            )
    return items


def _from_source_maps(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for u in _lines(rd / "source_maps" / "found.txt", limit=CAP_PER_SOURCE):
        impact = _impact_for_family("source_map", rules)
        items.append(
            _item(
                url=u,
                family="source_map",
                disposition="PATH_LEAD",
                impact=impact,
                reasons=["source_map_found_path"],
                source="source_maps/found.txt",
                stage="source_maps",
            )
        )
    return items


def _from_js_secrets(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for u in _lines(rd / "js" / "secrets_high.txt", limit=30):
        items.append(
            _item(
                url=u[:400],
                family="js_secret",
                disposition="PATH_LEAD",
                impact="credentials",
                reasons=["js_secret_candidate_review_only"],
                source="js/secrets_high.txt",
                stage="javascript",
            )
        )
    return items


def _from_github(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for row in _jsonl(rd / "github_exposure" / "candidates.jsonl", limit=CAP_PER_SOURCE):
        url = str(row.get("html_url") or row.get("url") or "")
        if not url:
            repo = row.get("repo") or ""
            path = row.get("path") or ""
            url = f"{repo}/{path}".strip("/")
        items.append(
            _item(
                url=url[:500],
                family="github",
                disposition="PATH_LEAD",
                impact="credentials",
                reasons=["github_exposure_candidate", str(row.get("query_id") or "")],
                source="github_exposure/candidates.jsonl",
                stage="github_exposure",
            )
        )
    for u in _lines(rd / "js" / "github_exposure_slice.txt", limit=20):
        items.append(
            _item(
                url=u[:500],
                family="github",
                disposition="PATH_LEAD",
                impact="credentials",
                reasons=["github_slice_line"],
                source="js/github_exposure_slice.txt",
                stage="github_exposure",
            )
        )
    return items


def _from_priority_urls(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rel in ("urls/priority_high.txt", "urls/priority_disclosure.txt"):
        for u in _lines(rd / rel, limit=8000):
            if not _SENS_URL.search(u):
                continue
            family = _path_family(urlparse(u).path or u)
            impact = _impact_for_family(family, rules)
            items.append(
                _item(
                    url=u[:400],
                    family=family if family != "unknown" else "priority_url",
                    disposition="PATH_LEAD",
                    impact=impact,
                    reasons=["priority_sensitive_url_pattern"],
                    source=rel,
                    stage="url_priority",
                )
            )
            if len(items) >= CAP_PER_SOURCE:
                break
    return items


def _from_cloud(rd: Path, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for rel in (
        "cloud/exposure_candidates.txt",
        "cloud/s3_candidates.txt",
        "detection/cloud_exposure_summary.json",
    ):
        p = rd / rel
        if rel.endswith(".json"):
            j = _load_json(p)
            if not j:
                continue
            # only pointer counts — avoid treating summary as findings
            n = j.get("candidates") or j.get("count") or j.get("hits")
            if n:
                items.append(
                    _item(
                        url=f"cloud_summary:{n}",
                        family="cloud",
                        disposition="PATH_LEAD",
                        impact="none",
                        reasons=["cloud_summary_pointer_review_detection"],
                        source=rel,
                        stage="cloud_exposure",
                    )
                )
            continue
        for u in _lines(p, limit=25):
            items.append(
                _item(
                    url=u[:400],
                    family="cloud",
                    disposition="PATH_LEAD",
                    impact="none",
                    reasons=["cloud_candidate_needs_policy_check"],
                    source=rel,
                    stage="cloud_exposure",
                )
            )
    return items


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rank = {"CONTENT_SUPPORTED": 0, "PATH_LEAD": 1, "INCONCLUSIVE": 2}
    items_sorted = sorted(
        items,
        key=lambda x: (
            rank.get(str(x.get("disposition")), 9),
            0 if x.get("report_ready") else 1,
            x.get("url") or "",
        ),
    )
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for it in items_sorted:
        key = (it.get("url") or "").rstrip("/").lower()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(it)
    return out


def build(rd: Path, repo_root: Path) -> dict[str, Any]:
    rules = _load_rules(repo_root)
    raw: list[dict[str, Any]] = []
    raw += _from_probe_jsonl(rd, rules)
    raw += _from_path_lists(rd, rules)
    raw += _from_source_maps(rd, rules)
    raw += _from_js_secrets(rd, rules)
    raw += _from_github(rd, rules)
    raw += _from_priority_urls(rd, rules)
    raw += _from_cloud(rd, rules)
    items = _dedupe(raw)[:CAP_ITEMS]
    sig = [i for i in items if i.get("disposition") == "CONTENT_SUPPORTED"]
    path_only = [i for i in items if i.get("disposition") == "PATH_LEAD"]
    ready = [i for i in sig if i.get("report_ready")]
    by_family: dict[str, int] = {}
    by_stage: dict[str, int] = {}
    for i in items:
        f = str(i.get("family") or "?")
        s = str(i.get("stage") or "?")
        by_family[f] = by_family.get(f, 0) + 1
        by_stage[s] = by_stage.get(s, 0) + 1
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
        "by_stage": by_stage,
        "items": items,
        "signature_items": sig[:CAP_ITEMS],
        "sources_scanned": [
            "info_disclosure/derived_probes.jsonl",
            "info_disclosure/probe_results.jsonl",
            "info_disclosure/archive_sensitive_probes.jsonl",
            "info_disclosure/historical_validations.jsonl",
            "info_disclosure/* path lists",
            "source_maps/found.txt",
            "js/secrets_high.txt",
            "github_exposure/candidates.jsonl",
            "urls/priority_high.txt",
            "cloud candidates",
        ],
        "note": (
            "SIGNATURE = CONTENT_SUPPORTED body structure from any stage. "
            "PATH_LEAD = sensitive path without verified body. Never CONFIRMED."
        ),
    }


def render_md(report: dict[str, Any]) -> str:
    c = report.get("counts") or {}
    lines = [
        "# EXPOSURE_SIGNATURES — cross-stage Tips desk",
        "",
        report.get("note") or "",
        "",
        f"- **signature_match:** {c.get('signature_match', 0)}",
        f"- **path_lead:** {c.get('path_lead', 0)}",
        f"- **report_ready_hint:** {c.get('report_ready_hint', 0)}",
        f"- **total (deduped):** {c.get('total', 0)}",
        "",
        "## By stage",
        "",
    ]
    for k, v in sorted((report.get("by_stage") or {}).items(), key=lambda x: (-x[1], x[0])):
        lines.append(f"- `{k}`: {v}")
    lines += ["", "## Signature matches (open first)", ""]
    sig = report.get("signature_items") or []
    if not sig:
        lines.append("_None this run — empty is valid on hardened targets._")
        lines.append("")
    for it in sig[:50]:
        lines.append(
            f"- `{it.get('url')}` — **{it.get('family')}** / impact=`{it.get('impact_hint')}` "
            f"/ stage=`{it.get('stage')}` / report_ready={it.get('report_ready')}"
        )
        if it.get("reasons"):
            lines.append(f"  - reasons: {', '.join(str(x) for x in it['reasons'][:6])}")
        lines.append(f"  - source: `{it.get('source')}`")
    path_leads = [i for i in (report.get("items") or []) if i.get("disposition") == "PATH_LEAD"]
    if path_leads:
        lines += ["", "## Path leads (no body / review)", ""]
        for it in path_leads[:25]:
            lines.append(
                f"- `{it.get('url')}` — {it.get('family')} / stage=`{it.get('stage')}` "
                f"_(source: {it.get('source')})_"
            )
    lines += [
        "",
        "## Next",
        "",
        "1. `triage/EASY_WINS.md`",
        "2. `triage/DISCLOSURE_DESK.md`",
        "3. `triage/SECRETS_REVIEW.md`",
        "4. Hunter queue only after easy wins",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build cross-stage Exposure Signature Desk")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--repo-root", default="")
    args = ap.parse_args()
    rd = Path(args.results_dir)
    repo_root = Path(args.repo_root) if args.repo_root else _ROOT.parent
    triage = rd / "triage"
    meta = rd / "meta"
    triage.mkdir(parents=True, exist_ok=True)
    meta.mkdir(parents=True, exist_ok=True)

    if not rd.is_dir():
        report: dict[str, Any] = {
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
    with (triage / "EXPOSURE_DESK.jsonl").open("w", encoding="utf-8") as fh:
        for it in report.get("items") or []:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")

    phase = {
        "schema": "bugbountyci.phase.v1",
        "phase": "exposure_signature_desk",
        "status": "ok" if report.get("status") == "OK" else "not_run",
        "counts": report.get("counts") or {},
        "by_stage": report.get("by_stage") or {},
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
                "by_stage": report.get("by_stage") or {},
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

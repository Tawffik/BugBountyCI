#!/usr/bin/env python3
"""Tips mile: filter passive URLs for sensitive patterns → bounded live probe → snippets.

Writes info_disclosure/archive_sensitive_probes.jsonl + summary.
Never CONFIRMED. Soft-fail friendly.
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
import sys
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import in_scope_url  # noqa: E402
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scope_guard  # noqa: E402

SENS = re.compile(
    r"(\.env($|\?|\.)|\.git|/backup|\.bak($|\?)|\.sql($|\?)|\.map($|\?)|"
    r"swagger|openapi|api-docs|docker-compose|kubeconfig|"
    r"web\.config|phpinfo|\.aws/credentials|config\.(json|yml|php)|"
    r"secrets\.(json|yml)|/\.htaccess|"
    r"\.gitlab-ci|Jenkinsfile|/metrics|/debug/pprof)",
    re.I,
)
SPA_MARKERS = ("<!doctype html", "<html", "__NEXT_DATA__", "id=\"root\"", "id='root'")


def _lines(path: Path, limit: int) -> list[str]:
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


def _fetch(url: str, timeout: float = 12.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers=scope_guard.headers_or_exit(url, {}),
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(8000)
            body = raw.decode("utf-8", errors="replace")
            return {
                "status": getattr(resp, "status", None) or resp.getcode(),
                "body": body,
                "error": None,
            }
    except urllib.error.HTTPError as e:
        raw = e.read(4000) if hasattr(e, "read") else b""
        body = raw.decode("utf-8", errors="replace") if raw else ""
        return {"status": e.code, "body": body, "error": f"http_{e.code}"}
    except Exception as e:
        return {"status": None, "body": "", "error": type(e).__name__}


def _disposition(status: int | None, body: str) -> str:
    b = (body or "")[:2000].lower()
    if status is None:
        return "ERROR"
    if any(m in b for m in SPA_MARKERS) and status in (200, 304):
        return "SPA_CATCHALL"
    if status == 200 and len(body.strip()) > 20 and not any(m in b for m in SPA_MARKERS):
        # Content lead only with sensitive markers — bare 200 is OBSERVED
        if any(x in b for x in ('db_password', 'api_key', 'aws_access', 'private_key', '-----begin', 'mysql', 'postgres', 'mongodb', 'jdbc:', 'cloudinary_api_secret', 'app_secret', 'authorization: bearer')) or b.strip().startswith(('{', '[', 'pk\x03', 'sqllite')):
            return "CONTENT_LEAD"
        return "OBSERVED_200"
    if status in (401, 403):
        return "AUTH_OR_FORBIDDEN"
    if status == 404:
        return "NOT_FOUND"
    return f"STATUS_{status}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--budget", type=int, default=40)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    rd = Path(args.results_dir)
    out_dir = rd / "info_disclosure"
    out_dir.mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)

    target = (args.target or "").strip()
    candidates: list[str] = []
    seen: set[str] = set()
    # Prefer historical/sensitive boards first. Scope at collect-time so OOS
    # matches cannot fill the budget and then wipe the list (root cause of
    # candidates_considered=0 with huge waymore on scoped targets).
    source_files = (
        "urls/sensitive_files.txt",
        "urls/wayback_important_ext_candidates.txt",
        "urls/surface_historical_interesting.txt",
        "urls/priority_high.txt",
        "urls/juicy.txt",
        "urls/waymore.txt",
        "urls/wayback.txt",
        "urls/gau.txt",
        "urls/all.txt",
    )
    budget_pool = max(args.budget * 5, 80)

    def _accept(u: str) -> bool:
        u = (u or "").strip()
        if not u or not u.startswith("http") or len(u) > 300:
            return False
        if not SENS.search(u):
            return False
        key = u.split("#")[0]
        if key in seen:
            return False
        if target and not in_scope_url(u, target):
            return False
        seen.add(key)
        candidates.append(u)
        return True

    # FUEL priority: prior sensitive paths + content leads first
    for u in _lines(rd / "fuel" / "sensitive_paths.txt", 5000):
        u2 = (u or "").strip()
        if not u2.startswith("http"):
            continue
        key = u2.split("#")[0]
        if key in seen:
            continue
        if target and not in_scope_url(u2, target):
            continue
        if SENS.search(u2) or "config" in u2.lower() or ".env" in u2.lower():
            seen.add(key)
            candidates.append(u2)
    clp = rd / "fuel" / "content_leads.jsonl"
    if clp.is_file():
        for line in clp.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            u2 = str((o or {}).get("url") or "").strip()
            if not u2.startswith("http"):
                continue
            key = u2.split("#")[0]
            if key in seen:
                continue
            if target and not in_scope_url(u2, target):
                continue
            seen.add(key)
            candidates.insert(0, u2)

    for rel in source_files:
        for u in _lines(rd / rel, 100000):

            _accept(u)
            if len(candidates) >= budget_pool:
                break
        if len(candidates) >= budget_pool:
            break

    # Seed live misconfig paths only when in-scope sensitive list is empty
    if not candidates:
        live_hosts: list[str] = []
        for rel in ("live/hostname_targets.txt", "live/live.txt"):
            for line in _lines(rd / rel, 200):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("http"):
                    live_hosts.append(s.rstrip("/"))
                else:
                    host = s.split("/")[0]
                    live_hosts.append("https://" + host)
                if len(live_hosts) >= 30:
                    break
            if len(live_hosts) >= 30:
                break
        seed_paths = (
            "/.env", "/.git/config", "/.git/HEAD", "/backup.sql", "/phpinfo.php",
            "/actuator/env", "/swagger-ui.html", "/v2/api-docs", "/config.json",
            "/.aws/credentials", "/web.config", "/api/swagger.json",
            "/.env.production", "/.env.local", "/docker-compose.yml",
        )
        for base in live_hosts:
            for path in seed_paths:
                u = base.rstrip("/") + path
                if target and not in_scope_url(u, target):
                    continue
                key = u.split("#")[0]
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(u)

    # Keep any fuel-fronted URLs first, then shorter paths
    head = candidates[: min(30, len(candidates))]
    tail = candidates[min(30, len(candidates)):]
    tail.sort(key=lambda x: (len(x), x))
    ordered = []
    seen_u: set[str] = set()
    for u in head + tail:
        if u not in seen_u:
            seen_u.add(u)
            ordered.append(u)
    planned = ordered[: max(0, args.budget)]
    rows: list[dict[str, Any]] = []
    expand_extra: list[str] = []
    EXPAND_PATHS = (
        "/config.json", "/.env", "/.env.production", "/.env.local",
        "/.git/config", "/.git/HEAD",
        "/api", "/api/", "/swagger.json", "/swagger-ui.html",
        "/v2/api-docs", "/v3/api-docs", "/openapi.json",
        "/actuator", "/actuator/env", "/actuator/health",
        "/.well-known/openid-configuration",
    )

    def _probe_one(u: str) -> dict:
        r = _fetch(u)
        disp = _disposition(r.get("status"), r.get("body") or "")
        snippet = (r.get("body") or "").replace("\n", " ")[:180]
        return {
            "url": u,
            "status": r.get("status"),
            "disposition": disp,
            "snippet": snippet,
            "error": r.get("error"),
            "classification": "LEAD" if disp in ("CONTENT_LEAD", "AUTH_OR_FORBIDDEN") else "OBSERVED",
            "never_confirmed": True,
        }

    for u in planned:
        row = _probe_one(u)
        rows.append(row)
        if row["disposition"] == "CONTENT_LEAD":
            try:
                from urllib.parse import urlparse as _up
                pu = _up(u)
                base = f"{pu.scheme}://{pu.netloc}"
            except Exception:
                continue
            for path in EXPAND_PATHS:
                eu = base.rstrip("/") + path
                if eu in seen_u:
                    continue
                if target and not in_scope_url(eu, target):
                    continue
                expand_extra.append(eu)
                seen_u.add(eu)
                if len(expand_extra) >= max(6, args.budget // 4):
                    break

    for u in expand_extra:
        if len(rows) >= args.budget + max(6, args.budget // 4):
            break
        rows.append(_probe_one(u))

    leads = [x for x in rows if x["disposition"] in ("CONTENT_LEAD", "AUTH_OR_FORBIDDEN")]
    summary = {
        "schema": "bugbountyci.archive_sensitive_probe.v1",
        "budget": args.budget,
        "candidates_considered": len(candidates),
        "candidates_planned": len(planned),
        "probed": len(rows),
        "leads": len(leads),
        "by_disposition": {},
        "note": "Tips archive→live mile. LEAD only — not vulnerability confirmation.",
    }
    for x in rows:
        d = x["disposition"]
        summary["by_disposition"][d] = summary["by_disposition"].get(d, 0) + 1

    with (out_dir / "archive_sensitive_probes.jsonl").open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    (out_dir / "archive_sensitive_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (rd / "meta" / "phases" / "archive_sensitive_probe.json").write_text(
        json.dumps(
            {
                "phase": "archive_sensitive_probe",
                "status": "ok" if rows else "empty",
                "detail": f"probed={len(rows)} leads={len(leads)}",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"probed": len(rows), "leads": len(leads)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

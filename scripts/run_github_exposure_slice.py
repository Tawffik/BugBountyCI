#!/usr/bin/env python3
"""P1b GitHub exposure slice — Playbook-aligned, provider-status honest."""
from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

API = "https://api.github.com/search/code"


def load_registry(path: Path) -> list[dict[str, Any]]:
    return list(json.loads(path.read_text(encoding="utf-8")).get("queries") or [])


def _base_token(target: str) -> str:
    t = (target or "").lower().strip()
    t = re.sub(r"\.(com|net|org|io|co|dev|app|ch|fr|br)(\.[a-z]{2})?$", "", t)
    return t.split(".")[-1] if t else ""


# Credential-shaped paths — domain may only appear in *file content* (already matched by GH search)
SECRET_PATH = re.compile(
    r"(?:^|/|\.)("
    r"env(?:\.[A-Za-z0-9_.-]+)?|"
    r"credentials?(?:\.[A-Za-z0-9_.-]+)?|"
    r"secrets?(?:\.[A-Za-z0-9_.-]+)?|"
    r"id_rsa|id_ed25519|private[._-]?key|\.pem|"
    r"aws|service[_-]?account|"
    r"docker-compose|kubeconfig|"
    r"config\.(?:ya?ml|json|toml|ini)|"
    r"settings\.(?:py|json|ya?ml)|"
    r"application\.(?:ya?ml|properties)|"
    r"terraform\.tfvars|\.npmrc"
    r")(?:$|/|\.)",
    re.I,
)


def keep_github_hit(repo: str, path: str, html_url: str, target: str) -> tuple[bool, str]:
    """Domain-scoped code search already matched content; do not require domain in repo path.

    #196 cloudinary: raw_items>0 but kept=0 because in_scope required target in repo/path only.
    """
    t = (target or "").lower().strip()
    blob = f"{html_url} {repo} {path}".lower()
    if t and t in blob:
        return True, "domain_in_repo_path_or_url"
    base = _base_token(target)
    repo_l = (repo or "").lower()
    path_l = (path or "").lower()
    if base and len(base) >= 4 and base in repo_l:
        return True, "base_token_in_repo"
    if path_l and SECRET_PATH.search(path_l):
        return True, "secret_shaped_path_under_domain_query"
    # Official org shorthand: cloudinary/*, cloudinary-community/*
    if base and len(base) >= 4 and (repo_l.startswith(base + "/") or f"/{base}-" in f"/{repo_l}"):
        return True, "org_prefix_repo"
    return False, "weak_attribution"


def redact(s: str, limit: int = 160) -> str:
    if not s:
        return ""
    s = re.sub(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*\S+", r"\1=[REDACTED]", s)
    s = re.sub(r"AKIA[0-9A-Z]{12,}", "AKIA[REDACTED]", s)
    return s[:limit]


def github_search(token: str, query: str, per_page: int = 5) -> tuple[str, list[dict[str, Any]], str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "BugBountyCI-github-exposure-slice",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    q = urllib.parse.urlencode({"q": query, "per_page": str(per_page)})
    req = urllib.request.Request(f"{API}?{q}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            items = body.get("items") or []
            if not items:
                return "COMPLETED_ZERO", [], "total_count=%s" % body.get("total_count", 0)
            return "COMPLETED_WITH_CANDIDATES", items, "total_count=%s" % body.get("total_count", 0)
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")[:200].replace("\n", " ")
        except Exception:
            body = ""
        if e.code == 401:
            return "ERROR", [], f"http_401_bad_token_or_missing_code_search {body}"
        if e.code in (403, 429):
            return "RATE_LIMIT", [], f"http_{e.code} {body}"
        if e.code == 422:
            return "ERROR", [], f"http_422 {body}"
        return "ERROR", [], f"http_{e.code} {body}"
    except Exception as e:
        return "ERROR", [], type(e).__name__


def run(rd: Path, target: str, token: str | None, registry_path: Path, max_per_query: int = 5) -> dict:
    out_dir = rd / "github_exposure"
    out_dir.mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)

    if not token:
        summary = {
            "schema": "bugbountyci.github_exposure_slice_summary.v1",
            "target": target,
            "provider_status": "NOT_CONFIGURED",
            "queries_run": 0,
            "candidates_kept": 0,
            "note": "GITHUB_TOKEN missing",
        }
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        phase = {
            "phase": "github_exposure_slice",
            "status": "NOT_CONFIGURED",
            "detail": "no token",
            "provider_status": "NOT_CONFIGURED",
        }
        (rd / "meta" / "phases" / "github_exposure_slice.json").write_text(json.dumps(phase, indent=2) + "\n")
        (rd / "meta" / "phases" / "github_recon.json").write_text(
            json.dumps({
                "phase": "github_recon",
                "status": "NOT_CONFIGURED",
                "detail": "no token",
                "provider_status": "NOT_CONFIGURED",
            }, indent=2) + "\n"
        )
        print(json.dumps(summary))
        return summary

    queries = load_registry(registry_path)
    # Prefer priority=1; cap to avoid secondary rate limits (#176: 17×429)
    max_q = int(os.environ.get("GITHUB_EXPOSURE_MAX_QUERIES") or 0)
    if max_q <= 0:
        try:
            max_q = int(json.loads(registry_path.read_text(encoding="utf-8")).get("default_max_queries") or 8)
        except Exception:
            max_q = 8
    queries = sorted(queries, key=lambda q: int(q.get("priority") or 99))[: max(1, max_q)]
    executions = []
    kept_rows = []
    for q in queries:
        qid = q.get("query_id") or "unknown"
        query = (q.get("template") or "").replace("{target}", target)
        status, items, detail = github_search(token, query, per_page=max_per_query)
        exec_rec = {
            "query_id": qid,
            "family": q.get("family"),
            "hypothesis": q.get("hypothesis"),
            "query": query,
            "provider_status": status,
            "detail": detail,
            "raw_items": len(items),
            "kept": 0,
        }
        for it in items:
            html_url = it.get("html_url") or ""
            repo = (it.get("repository") or {}).get("full_name") or ""
            path = it.get("path") or ""
            ok, reason = keep_github_hit(repo, path, html_url, target)
            if not ok:
                continue
            # reason recorded on row for operator triage
            kept_rows.append({
                "schema": "bugbountyci.github_exposure_candidate.v1",
                "query_id": qid,
                "family": q.get("family"),
                "hypothesis": q.get("hypothesis"),
                "evidence_type": q.get("evidence_type"),
                "html_url": html_url,
                "repo": repo,
                "path": path,
                "name": it.get("name"),
                "classification": "LEAD",
                "never_confirmed": True,
                "keep_reason": reason,
            })
            exec_rec["kept"] += 1
        executions.append(exec_rec)
        if status == "RATE_LIMIT":
            break
        time.sleep(4.0)

    statuses = [e["provider_status"] for e in executions]
    completed = [s for s in statuses if str(s).startswith("COMPLETED")]
    if any(s == "COMPLETED_WITH_CANDIDATES" for s in statuses):
        overall = "COMPLETED_WITH_CANDIDATES"
        if any(s == "ERROR" for s in statuses):
            overall = "PARTIAL"  # some queries succeeded, some auth/query errors
    elif statuses and all(s == "COMPLETED_ZERO" for s in statuses):
        overall = "COMPLETED_ZERO"
    elif any(s == "RATE_LIMIT" for s in statuses) and not completed:
        overall = "RATE_LIMIT"
    elif any(s == "ERROR" for s in statuses):
        # Auth/query failure is never a successful empty scan
        overall = "PARTIAL" if completed else "ERROR"
    elif any(s == "RATE_LIMIT" for s in statuses):
        overall = "RATE_LIMIT"
    else:
        overall = statuses[0] if statuses else "NOT_RUN"

    summary = {
        "schema": "bugbountyci.github_exposure_slice_summary.v1",
        "target": target,
        "provider_status": overall,
        "queries_run": len(executions),
        "candidates_kept": len(kept_rows),
        "executions": executions,
        "playbook_source": "High-Signal Tips Playbook §2-3",
        "note": "LEAD only — do not use secrets; SI→Hunter OFF",
    }
    with (out_dir / "candidates.jsonl").open("w", encoding="utf-8") as fh:
        for r in kept_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    (rd / "js").mkdir(parents=True, exist_ok=True)
    with (rd / "js" / "github_exposure_slice.txt").open("w", encoding="utf-8") as fh:
        for r in kept_rows[:80]:
            fh.write(f"{r.get('html_url')} # {r.get('query_id')} {r.get('repo')}/{r.get('path')}\n")
    # Compat for filter_github_recon: "repo :: path"
    with (rd / "js" / "github_recon_raw.txt").open("w", encoding="utf-8") as fh:
        for r in kept_rows[:120]:
            repo = r.get("repo") or ""
            path = r.get("path") or ""
            if repo or path:
                fh.write(f"{repo} :: {path}\n")
    # Honest phase enums — never map ERROR/PARTIAL to ok/empty (audit B08)
    if overall in ("COMPLETED_ZERO", "COMPLETED_WITH_CANDIDATES"):
        phase_status = "OK" if overall == "COMPLETED_WITH_CANDIDATES" else "EMPTY_VALID"
    elif overall == "RATE_LIMIT":
        phase_status = "RATE_LIMIT"
    elif overall == "NOT_CONFIGURED":
        phase_status = "NOT_CONFIGURED"
    elif overall == "PARTIAL":
        phase_status = "PARTIAL"
    elif overall == "ERROR":
        phase_status = "ERROR"
    else:
        phase_status = str(overall).upper() if overall else "NOT_RUN"

    phase_body = {
        "phase": "github_exposure_slice",
        "status": phase_status,
        "provider_status": overall,
        "detail": f"status={overall} kept={len(kept_rows)} queries_planned={len(queries)}",
        "candidates_kept": len(kept_rows),
        "queries_run": len(executions),
    }
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases" / "github_exposure_slice.json").write_text(
        json.dumps(phase_body, indent=2) + "\n"
    )
    # Mirror authoritative phase for github_recon consumers (single source of truth)
    (rd / "meta" / "phases" / "github_recon.json").write_text(
        json.dumps({
            "phase": "github_recon",
            "status": phase_status,
            "provider_status": overall,
            "detail": phase_body["detail"],
        }, indent=2) + "\n"
    )
    if overall == "RATE_LIMIT":
        (rd / "meta" / "github_exposure_rate_limited").write_text(
            "provider secondary rate limit — not a scope/funnel failure\n", encoding="utf-8"
        )
    print(json.dumps({"ok": True, "provider_status": overall, "kept": len(kept_rows)}))
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--token", default=os.environ.get("BBCI_GH_TOKEN") or os.environ.get("WORKFLOW_PAT") or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")
    ap.add_argument("--registry", default=str(Path(__file__).resolve().parents[1] / "config" / "github_exposure_queries.json"))
    ap.add_argument("--max-per-query", type=int, default=5)
    args = ap.parse_args()
    run(Path(args.results_dir), args.target, args.token or None, Path(args.registry), args.max_per_query)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

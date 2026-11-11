#!/usr/bin/env python3
"""Build cross-stage probe FUEL so later engines consume prior hits.

Writes under results/<run>/fuel/:
  403.txt                 — observed 401/403 URLs (smart_403 primary input)
  content_leads.jsonl     — CONTENT_LEAD / CONTENT_SUPPORTED rows
  config_apis.jsonl       — API/IdP URLs extracted from config-like bodies
  sensitive_paths.txt     — sensitive path URLs for archive/derived priority
  summary.json

This is intentional pipeline glue (not a new scanner).
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from pipeline.scope import in_scope_url, resolve_target_domain
except Exception:  # pragma: no cover
    def in_scope_url(u: str, t: str | None) -> bool:  # type: ignore
        return True

    def resolve_target_domain(*a, **k):  # type: ignore
        return None

URL_RE = re.compile(r"https?://[a-zA-Z0-9][a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,300}")
SENS_HINT = re.compile(
    r"(config\.json|/api|/public|openid|keycloak|actuator|\.env|\.git|"
    r"swagger|backup|admin|internal|graphql)",
    re.I,
)


def _add_url(store: list[str], seen: set[str], url: str, target: str | None) -> None:
    u = (url or "").strip().split()[0] if url else ""
    if not u.startswith("http"):
        return
    u = u.split("#")[0]
    if len(u) > 400:
        return
    if target and not in_scope_url(u, target):
        # allow partner APIs only into config_apis via separate path; fuel 403/sensitive stay in-scope
        return
    if u in seen:
        return
    seen.add(u)
    store.append(u)


def _iter_jsonl(path: Path):
    if not path.is_file() or path.stat().st_size == 0:
        return
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict):
            yield o


def _status_blocked(st) -> bool:
    try:
        return int(st) in (401, 403)
    except Exception:
        return False


def build(rd: Path, target: str | None) -> dict[str, Any]:
    fuel = rd / "fuel"
    fuel.mkdir(parents=True, exist_ok=True)
    target = target or resolve_target_domain(str(rd)) or ""

    blocked: list[str] = []
    blocked_seen: set[str] = set()
    sensitive: list[str] = []
    sens_seen: set[str] = set()
    content_rows: list[dict[str, Any]] = []
    config_apis: list[dict[str, Any]] = []
    cfg_seen: set[str] = set()

    # 1) live/blocked_surface.jsonl (actual producer format)
    for row in _iter_jsonl(rd / "live" / "blocked_surface.jsonl"):
        u = str(row.get("url") or row.get("input") or "")
        st = row.get("status_code") or row.get("status")
        if _status_blocked(st) or row.get("blocked"):
            _add_url(blocked, blocked_seen, u, target or None)

    # 2) archive + derived probe results
    for rel in (
        "info_disclosure/archive_sensitive_probes.jsonl",
        "info_disclosure/derived_probes.jsonl",
        "info_disclosure/wayback_important_ext_probes.jsonl",
    ):
        for row in _iter_jsonl(rd / rel):
            u = str(row.get("url") or "")
            disp = str(row.get("disposition") or "").upper()
            st = row.get("status")
            if _status_blocked(st) or disp in ("AUTH_OR_FORBIDDEN",):
                _add_url(blocked, blocked_seen, u, target or None)
            supported = bool(row.get("is_content_supported"))
            snip = str(row.get("snippet") or row.get("body_snippet") or row.get("body") or "")
            lead_disp = disp in ("CONTENT_LEAD", "CONTENT_SUPPORTED") or supported
            if isinstance(st, int) and 200 <= st < 300:
                cfg_like = (
                    "config.json" in u.lower()
                    or (
                        snip.strip().startswith("{")
                        and any(
                            k in snip
                            for k in ("clientId", "keycloak", "openid", "guaranteesApi", "apiUrl", "auth")
                        )
                    )
                )
                if cfg_like:
                    lead_disp = True
                    if disp in ("", "NONE", "INCONCLUSIVE", "OBSERVED_200"):
                        disp = "CONTENT_LEAD"
            if lead_disp:
                content_rows.append(
                    {
                        "url": u,
                        "disposition": disp or ("CONTENT_SUPPORTED" if supported else "CONTENT_LEAD"),
                        "status": st,
                        "snippet": snip[:240],
                        "source": rel,
                    }
                )
                _add_url(sensitive, sens_seen, u, target or None)
                if any(
                    k in snip.lower() or k in u.lower()
                    for k in ("config", "keycloak", "clientid", "openid", "api", "auth")
                ):
                    for m in URL_RE.findall(snip):
                        if m in cfg_seen:
                            continue
                        cfg_seen.add(m)
                        config_apis.append(
                            {
                                "url": m,
                                "from": u,
                                "note": "extracted_from_content_lead",
                                "in_target_scope": bool(target and in_scope_url(m, target)),
                            }
                        )

    # 3) exposure / sensitive lists
    for rel in (
        "urls/sensitive_files.txt",
        "urls/juicy.txt",
        "urls/priority_high.txt",
        "urls/wayback_important_200.txt",
        "urls/wayback_important_content_supported.txt",
        "fuel/sensitive_paths.txt",  # prior pass
    ):
        p = rd / rel
        if not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            u = line.strip().split()[0] if line.strip() else ""
            if u and SENS_HINT.search(u):
                _add_url(sensitive, sens_seen, u, target or None)

    # 4) live tech.json 401/403
    for src in ("tech.json", "live.json", "httpx.json"):
        p = rd / "live" / src
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(o, dict):
                continue
            st = o.get("status_code") or o.get("status-code") or o.get("status")
            if _status_blocked(st):
                _add_url(blocked, blocked_seen, str(o.get("url") or o.get("input") or ""), target or None)

    # Prefer shorter path-like blocked URLs first (often more actionable than host root)
    def _prio(u: str) -> tuple:
        try:
            path = urlparse(u).path or "/"
        except Exception:
            path = "/"
        return (0 if path not in ("", "/") else 1, len(path), u)

    blocked_sorted = sorted(blocked, key=_prio)
    sensitive_sorted = sorted(sensitive, key=lambda u: (len(u), u))

    (fuel / "403.txt").write_text("\n".join(blocked_sorted) + ("\n" if blocked_sorted else ""), encoding="utf-8")
    (fuel / "sensitive_paths.txt").write_text(
        "\n".join(sensitive_sorted) + ("\n" if sensitive_sorted else ""), encoding="utf-8"
    )
    with (fuel / "content_leads.jsonl").open("w", encoding="utf-8") as fh:
        for row in content_rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    with (fuel / "config_apis.jsonl").open("w", encoding="utf-8") as fh:
        for row in config_apis:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    summary = {
        "schema": "bugbountyci.probe_fuel.v1",
        "target": target,
        "blocked_403_count": len(blocked_sorted),
        "sensitive_path_count": len(sensitive_sorted),
        "content_lead_count": len(content_rows),
        "config_api_count": len(config_apis),
        "note": "Fuel for smart_403 / archive / derived priority — not vulnerabilities.",
    }
    (fuel / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    op = [
        "# Probe fuel — open after GATE_0 / with EASY_WINS",
        "",
        f"Target: `{target}`",
        f"- 401/403 URLs: **{len(blocked_sorted)}** → `fuel/403.txt` (smart_403 input)",
        f"- Content leads: **{len(content_rows)}** → `fuel/content_leads.jsonl`",
        f"- Config/API URLs extracted: **{len(config_apis)}** → `fuel/config_apis.jsonl`",
        f"- Sensitive paths: **{len(sensitive_sorted)}** → `fuel/sensitive_paths.txt`",
        "",
        "Next: authenticate only in-scope; treat config_apis as map not vuln.",
        "",
    ]
    (fuel / "OPERATOR.md").write_text("\n".join(op), encoding="utf-8")
    # Also mirror 403 list where older readers looked for txt boards
    live = rd / "live"
    live.mkdir(parents=True, exist_ok=True)
    (live / "blocked_surface.txt").write_text(
        "\n".join(blocked_sorted) + ("\n" if blocked_sorted else ""), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False))
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    build(Path(args.results_dir), args.target.strip() or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

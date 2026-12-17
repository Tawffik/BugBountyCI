#!/usr/bin/env python3
"""Build scanner feed lists from pipeline artifacts (cycle-driven inputs).

Produces under results/.../feed/:
  dalfox_urls.txt   — gf [xss] + URLs with params from arjun/PI (capped)
  corsy_urls.txt    — API/priority hosts (not random marketing hosts)
  crlf_urls.txt     — gf redirect/ssrf/xss + open-redirect-ish query URLs
  arjun_endpoints.txt — optional richer seeds for a second Arjun pass
  summary.json

Empty feeds are valid: downstream scanners MUST skip when empty.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


def _lines(p: Path, limit: int | None = None) -> list[str]:
    if not p.is_file():
        return []
    out: list[str] = []
    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
        if limit and len(out) >= limit:
            break
    return out


def _write(path: Path, rows: Iterable[str]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    uniq: list[str] = []
    seen: set[str] = set()
    for r in rows:
        r = r.strip()
        if not r or r in seen:
            continue
        seen.add(r)
        uniq.append(r)
    path.write_text("\n".join(uniq) + ("\n" if uniq else ""), encoding="utf-8")
    return len(uniq)


def _host_of(url: str) -> str:
    try:
        return (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
    except Exception:
        return ""


def _in_scope(host: str, target: str) -> bool:
    if not host or not target:
        return True
    t = target.lower().lstrip(".")
    h = host.lower()
    return h == t or h.endswith("." + t)


def _attach_params(url: str, params: list[str], max_params: int = 8) -> str:
    """Attach discovered param names with benign values for XSS tooling."""
    if not params:
        return url
    try:
        u = urlparse(url if "://" in url else f"https://{url}")
    except Exception:
        return url
    q = dict(parse_qsl(u.query, keep_blank_values=True))
    for p in params[:max_params]:
        name = p.strip()
        if not name or name in q:
            continue
        q[name] = "1"
    return urlunparse((u.scheme or "https", u.netloc, u.path or "/", "", urlencode(q), ""))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--dalfox-cap", type=int, default=40)
    ap.add_argument("--corsy-cap", type=int, default=25)
    ap.add_argument("--crlf-cap", type=int, default=40)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    feed = rd / "feed"
    feed.mkdir(parents=True, exist_ok=True)
    target = args.target.strip()

    # --- param names from Arjun + passive
    param_names: list[str] = []
    for rel in (
        "targeted/arjun_params.txt",
        "targeted/passive_params.txt",
    ):
        for line in _lines(rd / rel, 500):
            # formats: param | [host] param | url?x=
            if "://" in line and "?" in line:
                q = urlparse(line).query
                for k, _ in parse_qsl(q, keep_blank_values=True):
                    if k:
                        param_names.append(k)
            else:
                m = re.search(r"([A-Za-z_][A-Za-z0-9_\-]{0,64})\s*$", line)
                if m:
                    param_names.append(m.group(1))
    # PI json if present
    pi = rd / "detection" / "parameter_intelligence.json"
    if pi.is_file():
        try:
            data = json.loads(pi.read_text(encoding="utf-8", errors="replace"))
            # flexible shapes
            if isinstance(data, dict):
                for _ep, meta in (data.get("endpoints") or data.get("map") or {}).items():
                    if isinstance(meta, dict):
                        for p in meta.get("params") or meta.get("parameters") or []:
                            if isinstance(p, str):
                                param_names.append(p)
                            elif isinstance(p, dict) and p.get("name"):
                                param_names.append(str(p["name"]))
                    elif isinstance(meta, list):
                        param_names.extend(str(x) for x in meta if x)
        except Exception:
            pass
    param_names = list(dict.fromkeys(param_names))

    # --- Dalfox URLs
    dalfox: list[str] = []
    gf = rd / "urls" / "gf_categorized.txt"
    for line in _lines(gf, 5000):
        if line.lower().startswith("[xss]"):
            url = re.sub(r"^\[xss\]\s*", "", line, flags=re.I).strip()
            if url:
                dalfox.append(url)
    # URLs that already have query params
    for rel in ("urls/priority_query_urls.txt", "urls/priority_api.txt", "urls/all.txt"):
        for url in _lines(rd / rel, 2000):
            if "?" in url and "=" in url:
                host = _host_of(url)
                if _in_scope(host, target):
                    dalfox.append(url)
    # Enrich first N with arjun params
    enriched: list[str] = []
    for url in dalfox:
        if param_names and "?" in url:
            enriched.append(_attach_params(url, param_names, 6))
        else:
            enriched.append(url)
        if len(enriched) >= args.dalfox_cap * 2:
            break
    dalfox_n = _write(feed / "dalfox_urls.txt", enriched[: args.dalfox_cap])

    # --- Corsy: API-ish only
    corsy: list[str] = []
    for rel in (
        "urls/priority_api.txt",
        "js/api_endpoints.txt",
        "js/swagger.txt",
        "js/graphql.txt",
        "fuel/config_apis.jsonl",
    ):
        p = rd / rel
        if rel.endswith(".jsonl"):
            if p.is_file():
                for line in _lines(p, 200):
                    try:
                        row = json.loads(line)
                        u = row.get("url") or row.get("api") or row.get("base")
                        if u:
                            corsy.append(str(u))
                    except Exception:
                        pass
            continue
        for u in _lines(p, 500):
            corsy.append(u)
    # normalize to origin or full URL https
    corsy_norm: list[str] = []
    for u in corsy:
        if not u.startswith("http"):
            if "/" in u and not u.startswith("/"):
                u = "https://" + u
            elif u.startswith("/"):
                continue
            else:
                u = "https://" + u
        host = _host_of(u)
        if not _in_scope(host, target):
            continue
        # prefer API path hosts as full URL path root
        corsy_norm.append(u.split("?")[0].rstrip("/") or u)
    corsy_n = _write(feed / "corsy_urls.txt", corsy_norm[: args.corsy_cap])

    # --- CRLF
    crlf: list[str] = []
    for line in _lines(gf, 5000):
        low = line.lower()
        if low.startswith("[redirect]") or low.startswith("[ssrf]") or low.startswith("[xss]"):
            url = re.sub(r"^\[[^\]]+\]\s*", "", line).strip()
            if url and "?" in url:
                crlf.append(url)
    for rel in ("detection/open_redirect_candidates.txt", "detection/open_redirect_urls.txt"):
        crlf.extend(_lines(rd / rel, 200))
    # param names that look redirect-ish attached to live hosts
    redir_params = [p for p in param_names if re.search(r"redirect|url|next|return|goto|dest|continue|callback", p, re.I)]
    for host_line in _lines(rd / "live" / "hostname_targets.txt", 30):
        if not host_line.startswith("http"):
            host_line = "https://" + host_line
        if redir_params:
            crlf.append(_attach_params(host_line.rstrip("/") + "/", redir_params[:4], 4))
    crlf_n = _write(feed / "crlf_urls.txt", crlf[: args.crlf_cap])

    # Arjun second-pass endpoints (API only)
    arjun_ep: list[str] = []
    for rel in ("urls/priority_api.txt", "js/api_endpoints.txt"):
        for u in _lines(rd / rel, 80):
            if not u.startswith("http"):
                u = "https://" + u.lstrip("/")
            if _in_scope(_host_of(u), target):
                arjun_ep.append(u.split("?")[0])
    arjun_n = _write(feed / "arjun_endpoints.txt", arjun_ep[:15])

    summary = {
        "schema": "bugbountyci.scanner_feeds.v1",
        "target": target,
        "param_names": len(param_names),
        "dalfox_urls": dalfox_n,
        "corsy_urls": corsy_n,
        "crlf_urls": crlf_n,
        "arjun_endpoints": arjun_n,
        "note": "Feeds only — scanners skip on empty files",
    }
    (feed / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

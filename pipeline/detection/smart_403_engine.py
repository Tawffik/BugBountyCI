#!/usr/bin/env python3
"""
smart_403_engine.py — Bounded adaptive 403/401 bypass checks for Zero Track.

Source: Notion "Smart 403 Bypass Framework" (adaptive techniques + baseline/404
calibration + FP reduction). Integration rules for BugBountyCI:

  - Only runs on already-observed 401/403 URLs (smart-fuzzing / access-control /
    live hints) — never whole-site fuzz.
  - Hard caps on endpoints and probes (CI-safe).
  - Scope filter via pipeline.scope.
  - Classification: LEAD max for a single interesting diff; never CONFIRMED.
  - Complements AccessControlEngine (path mutations on blocked baselines) and
    optional early WAF_BYPASS toggle (host-root header probes only).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

try:
    from pipeline.scope import in_scope_url, resolve_target_domain, annotate_scope
except Exception:  # pragma: no cover
    def in_scope_url(u: str, t: Optional[str]) -> bool:  # type: ignore
        return False  # fail closed if scope module unavailable

    def resolve_target_domain(*a, **k):  # type: ignore
        return None

MAX_ENDPOINTS = 12
MAX_TECHNIQUES_PER_URL = 28
TIMEOUT = 8

# --- technique generators (lean subset of Notion framework) ---

HEADER_REWRITE = [
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Override-URL",
    "X-Forwarded-URI",
]
HEADER_IP = [
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Client-IP",
    "True-Client-IP",
]
IP_VALUES = ["127.0.0.1", "localhost", "::1"]
FAKE_EXT = [".js", ".css", ".json", ";.js", ";.css"]
AZURE_QUERY = ["?x=.js", "?x=.css", "?.js"]
END_SUFFIX = [
    "/", "/.", "/./", "/..;/", "%2f", "%00", "..;",
    "%252f",           # double-encoded slash (WAF norm fail)
    "%252e%252e%252f", # double-encoded ../
]
MID_INSERT = [
    "/%2e/", "/./", "/;/", "/..;/",
    "/%2e%2e/",        # nested traversal
    "/%252e%252e/",    # double-encoded nested
]


def _norm_url(u: str) -> str:
    u = (u or "").strip()
    if not u.startswith("http"):
        return ""
    try:
        p = urlparse(u)
        return urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))
    except Exception:
        return u.split()[0]


def _fingerprint(headers: Dict[str, str], server: str) -> str:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    server_l = (server or "").lower()
    blob = str(h).lower()
    if "microsoft-azure-application-gateway" in server_l or "x-azure" in blob:
        return "azure"
    if "cf-ray" in h or "cloudflare" in server_l:
        return "cloudflare"
    if "nginx" in server_l:
        return "nginx"
    if "x-amz-cf-id" in h or "amazon" in server_l:
        return "aws"
    if "x-middleware" in blob or "next" in server_l:
        return "nextjs"
    return "unknown"


def _probe(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]],
    user_agent: str,
    timeout: int,
) -> Optional[Dict[str, Any]]:
    cmd = [
        "curl", "-sk", "--max-time", str(timeout), "-X", method,
        "-H", f"User-Agent: {user_agent}",
        "-D", "-", "-o", "/tmp/s403_body_$$", "-w", "\n%{http_code}",
        "--max-redirs", "0",
    ]
    # Use process substitution style via temp files for reliability
    body_path = f"/tmp/s403_body_{os.getpid()}_{hash(url) & 0xFFFF}"
    cmd = [
        "curl", "-sk", "--max-time", str(timeout), "-X", method,
        "-H", f"User-Agent: {user_agent}",
        "-D", "-", "-o", body_path, "-w", "\n%{http_code}",
        "--max-redirs", "0",
    ]
    for k, v in (headers or {}).items():
        cmd.extend(["-H", f"{k}: {v}"])
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        out = r.stdout or ""
        parts = out.rsplit("\n", 1)
        status_str = parts[-1].strip() if parts else ""
        if not status_str.isdigit():
            return None
        status = int(status_str)
        header_blob = parts[0] if len(parts) > 1 else ""
        body = b""
        if os.path.isfile(body_path):
            with open(body_path, "rb") as f:
                body = f.read()
            try:
                os.remove(body_path)
            except OSError:
                pass
        hdrs: Dict[str, str] = {}
        server = ""
        location = ""
        ctype = ""
        for line in header_blob.splitlines():
            if ":" in line and not line.lower().startswith("http/"):
                k, v = line.split(":", 1)
                k, v = k.strip(), v.strip()
                hdrs[k] = v
                lk = k.lower()
                if lk == "server":
                    server = v
                elif lk == "location":
                    location = v
                elif lk == "content-type":
                    ctype = v
        return {
            "status": status,
            "length": len(body),
            "body_hash": hashlib.sha256(body[:4096]).hexdigest()[:16],
            "content_type": ctype,
            "location": location,
            "server": server,
            "headers": hdrs,
        }
    except Exception:
        return None


def is_interesting(baseline: Dict[str, Any], cand: Dict[str, Any], calib: Optional[Dict[str, Any]]) -> Tuple[bool, str]:
    """Behavioral signal only — never proof of authorization bypass.

    403→200 with large generic HTML / SPA / 404-calibration match is noise.
    """
    if not cand or not baseline:
        return False, ""
    reasons: List[str] = []
    if cand["status"] == baseline["status"] and cand["body_hash"] == baseline["body_hash"]:
        return False, "identical to baseline"
    # Empty redirects are not bypasses
    if cand["status"] in (301, 302, 303, 307, 308) and int(cand.get("length") or 0) <= 64:
        return False, "empty redirect"
    if cand["status"] in (404, 429, 410):
        return False, f"status {cand['status']} not a bypass"
    if cand["status"] != baseline["status"]:
        if cand["status"] in (200, 201, 202, 204, 301, 302, 307, 308, 401, 405):
            reasons.append(f"status {baseline['status']}→{cand['status']}")
        else:
            return False, "status not actionable"
    if calib and cand["status"] == calib.get("status") and abs(cand["length"] - calib.get("length", 0)) < 40:
        if cand["body_hash"] == calib.get("body_hash"):
            return False, "matches 404 calibration"
    # Same body fingerprint as calibration path → generic catch-all / SPA
    if calib and cand.get("body_hash") and cand["body_hash"] == calib.get("body_hash"):
        return False, "body fingerprint matches 404 calibration (SPA/catchall)"
    if abs(cand["length"] - baseline["length"]) > 50:
        reasons.append(f"len_delta={cand['length'] - baseline['length']}")
    if cand.get("content_type") and baseline.get("content_type") and cand["content_type"] != baseline["content_type"]:
        reasons.append("content-type changed")
    loc = (cand.get("location") or "").lower()
    if any(x in loc for x in ("login", "signin", "sign-in", "auth", "forbidden", "denied")):
        return False, "redirect to auth/deny"
    # Status-only change to 200 with huge HTML and no other signal → weak; still LEAD
    # but require either len delta, content-type change, or non-calib body
    if reasons:
        # If only status changed and body matches calibration length band, reject
        if (
            len(reasons) == 1
            and reasons[0].startswith("status ")
            and calib
            and abs(int(cand.get("length") or 0) - int(calib.get("length") or 0)) < 200
        ):
            return False, "status change only; body size near 404 calibration"
        return True, ", ".join(reasons)
    # status same but body changed substantially
    if cand["body_hash"] != baseline["body_hash"] and abs(cand["length"] - baseline["length"]) > 80:
        if calib and cand["body_hash"] == calib.get("body_hash"):
            return False, "body change matches 404 calibration"
        return True, "body changed vs baseline"
    return False, ""


def gen_techniques(url: str, tech: str) -> List[Tuple[str, str, Dict[str, str], str]]:
    """Return list of (technique, method, headers, request_url)."""
    out: List[Tuple[str, str, Dict[str, str], str]] = []
    parsed = urlparse(url)
    path = parsed.path or "/"
    base = url.rstrip("/")
    root = f"{parsed.scheme}://{parsed.netloc}/"

    def add(name: str, method: str, u: str, headers: Optional[Dict[str, str]] = None):
        out.append((name, method, headers or {}, u))

    # Core high-value from Notion, ordered by adaptive profile
    def header_rewrite():
        for h in HEADER_REWRITE:
            add("header-rewrite", "GET", root, {h: path})
            add("header-rewrite", "GET", url, {h: path})

    def header_ip():
        for h in HEADER_IP:
            for v in IP_VALUES[:2]:
                add("header-ip", "GET", url, {h: v})

    def endpaths():
        for s in END_SUFFIX:
            add("endpath", "GET", base + s, None)

    def fake_ext():
        for e in FAKE_EXT:
            add("fake-ext", "GET", base + e, None)

    def azure_q():
        for q in AZURE_QUERY:
            add("azure-query", "GET", url + q, None)

    def midpaths():
        segs = [s for s in path.split("/") if s]
        if not segs:
            return
        last = segs[-1]
        prefix = "/" + "/".join(segs[:-1]) if len(segs) > 1 else ""
        for mid in MID_INSERT:
            add("midpath", "GET", f"{parsed.scheme}://{parsed.netloc}{prefix}{mid}{last}", None)

    def methods():
        for m in ("POST", "PUT", "OPTIONS", "HEAD"):
            add(f"method-{m}", m, url, None)
        add("method-override", "GET", url, {"X-HTTP-Method-Override": "POST"})
        add("method-override-put", "POST", url, {"X-HTTP-Method-Override": "PUT"})

    def case_mix():
        # Hub / HackTricks: case-sensitive ACL on path segment
        segs = [s for s in path.split("/") if s]
        if not segs:
            return
        last = segs[-1]
        if last.isalpha() or any(c.isalpha() for c in last):
            mixed = "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(last))
            upper = last.upper()
            prefix = "/" + "/".join(segs[:-1]) if len(segs) > 1 else ""
            for variant in (mixed, upper):
                if variant != last:
                    add("case-mix", "GET", f"{parsed.scheme}://{parsed.netloc}{prefix}/{variant}", None)

    def char_encode():
        segs = path.rstrip("/").split("/")
        last = segs[-1] if segs else ""
        if last:
            enc = f"%{ord(last[0]):02x}" + last[1:]
            new_path = "/".join(segs[:-1] + [enc])
            add("char-encode", "GET", f"{parsed.scheme}://{parsed.netloc}/{new_path.lstrip('/')}", None)

    def norm_fail():
        """WAF URL-normalization failures (double encoding + nested paths)."""
        segs = [s for s in path.split("/") if s]
        if len(segs) < 1:
            return
        prefix = "/" + "/".join(segs[:-1]) if len(segs) > 1 else ""
        last = segs[-1]
        host_base = f"{parsed.scheme}://{parsed.netloc}"
        add("norm-nested", "GET", f"{host_base}{prefix}/%2e%2e/%2e%2e/{last}", None)
        add("norm-dblenc", "GET", f"{host_base}{prefix}/%252e%252e/{last}", None)
        if len(segs) >= 2:
            mid = "/".join(segs[:-1])
            add("norm-dblslash", "GET", f"{host_base}/{mid}%252f{last}", None)

    order = {
        "azure": [azure_q, header_ip, header_rewrite, endpaths, fake_ext, char_encode, norm_fail],
        "cloudflare": [fake_ext, char_encode, endpaths, header_rewrite, midpaths, norm_fail],
        "nginx": [midpaths, endpaths, header_rewrite, char_encode, case_mix, methods, norm_fail],
        "nextjs": [header_rewrite, methods, case_mix, endpaths, fake_ext, norm_fail],
        "unknown": [header_rewrite, methods, case_mix, endpaths, fake_ext, header_ip, midpaths, char_encode, norm_fail],
        "aws": [header_rewrite, header_ip, endpaths, fake_ext, norm_fail],
    }.get(tech, None) or [
        header_rewrite, methods, case_mix, endpaths, fake_ext, header_ip, midpaths, char_encode
    ]
    for gen in order:
        gen()
        if len(out) >= MAX_TECHNIQUES_PER_URL:
            break
    return out[:MAX_TECHNIQUES_PER_URL]


def collect_blocked_urls(results_dir: str, target: Optional[str], limit: int) -> List[str]:
    """Collect observed 401/403 (and blocked-surface) URLs for bounded techniques.

    Integration gap fix: parse AC engine_results + response_diffs robustly,
    and blocked_surface lists — empty collect made smart_403 a no-op even when
    access_control reported non-NOISE evidence.
    """
    found: List[str] = []
    seen = set()

    def add(u: str) -> None:
        u = _norm_url(u)
        if not u or u in seen:
            return
        if target and not in_scope_url(u, target):
            return
        seen.add(u)
        found.append(u)

    def status_is_blocked(st) -> bool:
        try:
            return int(st) in (401, 403)
        except Exception:
            return False

    # smart-fuzzing response diffs with 401/403
    rd = os.path.join(results_dir, "smart-fuzzing", "response_diffs.json")
    if os.path.isfile(rd):
        try:
            data = json.load(open(rd, encoding="utf-8", errors="replace"))
            rows = data if isinstance(data, list) else (
                data.get("diffs") or data.get("results") or data.get("items") or []
            )
            for row in rows:
                if not isinstance(row, dict):
                    continue
                st = row.get("status") or row.get("status_code") or (row.get("response") or {}).get("status")
                if not status_is_blocked(st):
                    continue
                add(str(row.get("url") or row.get("target") or row.get("uri") or ""))
        except Exception:
            pass

    # Access-control engine_results.json (list of engine run dicts)
    er = os.path.join(results_dir, "detection", "engine_results.json")
    if os.path.isfile(er):
        try:
            data = json.load(open(er, encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                data = [data]
            for eng in data or []:
                if not isinstance(eng, dict):
                    continue
                for ev in eng.get("evidence") or []:
                    if not isinstance(ev, dict):
                        continue
                    cand = ev.get("candidate") or {}
                    if not isinstance(cand, dict):
                        continue
                    turl = str(cand.get("target") or cand.get("url") or "")
                    # Prefer evidence that was actually a blocked baseline when noted
                    meta = cand.get("metadata") or {}
                    st = (
                        (ev.get("details") or {}).get("baseline_status")
                        or meta.get("baseline_status")
                        or meta.get("status")
                    )
                    if st is not None and not status_is_blocked(st):
                        # still allow LEAD/HIGH_SIGNAL paths — may need technique retry
                        cls = (ev.get("classification") or "").upper()
                        if cls not in ("LEAD", "HIGH_SIGNAL", "LOW_SIGNAL"):
                            continue
                    add(turl)
        except Exception:
            pass

    # Fuel layer (primary): built from prior probes + blocked_surface.jsonl
    for rel in (
        "fuel/403.txt",
        "live/blocked_surface.txt",
        "urls/blocked_surface.txt",
        "smart-fuzzing/blocked_urls.txt",
        "detection/blocked_urls.txt",
    ):
        pth = os.path.join(results_dir, rel)
        if not os.path.isfile(pth):
            continue
        try:
            with open(pth, encoding="utf-8", errors="replace") as f:
                for line in f:
                    add(line.strip().split()[0] if line.strip() else "")
                    if len(found) >= limit * 4:
                        break
        except Exception:
            pass

    # blocked_surface.jsonl (actual producer format — was previously ignored)
    bs_jsonl = os.path.join(results_dir, "live", "blocked_surface.jsonl")
    if os.path.isfile(bs_jsonl):
        try:
            with open(bs_jsonl, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    st = obj.get("status_code") or obj.get("status")
                    if status_is_blocked(st) or obj.get("blocked"):
                        add(str(obj.get("url") or obj.get("input") or ""))
                    if len(found) >= limit * 4:
                        break
        except Exception:
            pass

    # Admin-ish live hosts as last resort (host root only — techniques still bounded)
    if len(found) < max(3, limit // 2):
        for rel in ("live/hostname_targets.txt", "ai_infra/admin_panels.txt"):
            pth = os.path.join(results_dir, rel)
            if not os.path.isfile(pth):
                continue
            try:
                with open(pth, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        u = line.strip().split()[0] if line.strip() else ""
                        if not u:
                            continue
                        if not u.startswith("http"):
                            u = "https://" + u
                        low = u.lower()
                        if any(x in low for x in ("admin", "internal", "manage", "dashboard", "staging", "api")):
                            add(u)
                        if len(found) >= limit * 3:
                            break
            except Exception:
                pass

    return found[:limit]



def run_engine(
    results_dir: str,
    target: Optional[str] = None,
    user_agent: str = "Mozilla/5.0",
    max_endpoints: int = MAX_ENDPOINTS,
    timeout: int = TIMEOUT,
) -> Dict[str, Any]:
    target = target or resolve_target_domain(results_dir) or ""
    urls = collect_blocked_urls(results_dir, target or None, max_endpoints)
    out_dir = os.path.join(results_dir, "detection")
    os.makedirs(out_dir, exist_ok=True)
    findings_path = os.path.join(out_dir, "smart_403_findings.jsonl")
    summary_path = os.path.join(out_dir, "smart_403_summary.json")

    findings: List[Dict[str, Any]] = []
    stats = {
        "endpoints_selected": len(urls),
        "probes": 0,
        "leads": 0,
        "skipped_not_blocked": 0,
        "tech": {},
    }

    for url in urls:
        baseline = _probe("GET", url, None, user_agent, timeout)
        stats["probes"] += 1
        if not baseline:
            continue
        if baseline["status"] not in (401, 403):
            # Still allow if path was candidate but root-like 403 pages
            if baseline["status"] not in (401, 403, 404):
                stats["skipped_not_blocked"] += 1
                # only test if was expected blocked; skip open 200s
                if baseline["status"] < 400:
                    continue
        tech = _fingerprint(baseline.get("headers") or {}, baseline.get("server") or "")
        stats["tech"][tech] = stats["tech"].get(tech, 0) + 1
        parsed = urlparse(url)
        calib_url = f"{parsed.scheme}://{parsed.netloc}/thispathdoesnotexist404xyz123"
        calib = _probe("GET", calib_url, None, user_agent, timeout)
        stats["probes"] += 1

        for tech_name, method, headers, req_url in gen_techniques(url, tech):
            if target and not in_scope_url(req_url, target):
                continue
            cand = _probe(method, req_url, headers, user_agent, timeout)
            stats["probes"] += 1
            if not cand:
                continue
            ok, reason = is_interesting(baseline, cand, calib)
            if not ok:
                continue
            scope_meta = annotate_scope(req_url, target) if target else {}
            findings.append({
                "schema": "bugbountyci.smart_403.v1",
                "classification": "LEAD",
                "never_confirmed": True,
                "technique": tech_name,
                "tech_profile": tech,
                "target": url,
                "request_url": req_url,
                "scope_status": scope_meta.get("scope_status"),
                "scope_reason": scope_meta.get("scope_reason"),
                "root_target": scope_meta.get("root_target"),
                "method": method,
                "headers": headers,
                "baseline_status": baseline["status"],
                "candidate_status": cand["status"],
                "baseline_length": baseline["length"],
                "candidate_length": cand["length"],
                "reason": reason,
                "curl": _curl(method, req_url, headers),
                "limitations": "Single-run differential signal — not a confirmed bypass; human replay required",
            })
            stats["leads"] += 1

    with open(findings_path, "w", encoding="utf-8") as f:
        for row in findings:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    summary = {
        "schema": "bugbountyci.smart_403_summary.v1",
        "target_domain": target or "",
        "stats": stats,
        "findings": len(findings),
        "note": "LEAD only — Smart 403 is investigation signal, never CONFIRMED",
        "notion_source": "Smart 403 Bypass Framework — adaptive techniques + baseline/404 calibration",
    }
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")

    phase_dir = os.path.join(results_dir, "meta", "phases")
    os.makedirs(phase_dir, exist_ok=True)
    phase = {
        "phase": "smart_403",
        "status": "ok",
        "detail": f"endpoints={len(urls)} probes={stats['probes']} leads={stats['leads']}",
    }
    with open(os.path.join(phase_dir, "smart_403.json"), "w", encoding="utf-8") as f:
        json.dump(phase, f)
        f.write("\n")

    return summary


def _curl(method: str, url: str, headers: Dict[str, str]) -> str:
    parts = [f"curl -i -sS -k -X {method}"]
    for k, v in headers.items():
        parts.append(f"-H '{k}: {v}'")
    parts.append(f"'{url}'")
    return " ".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser(description="Bounded Smart 403 phase for Zero Track")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--user-agent", default="Mozilla/5.0")
    ap.add_argument("--max-endpoints", type=int, default=MAX_ENDPOINTS)
    ap.add_argument("--timeout", type=int, default=TIMEOUT)
    args = ap.parse_args()
    summary = run_engine(
        args.results_dir,
        target=args.target or None,
        user_agent=args.user_agent,
        max_endpoints=args.max_endpoints,
        timeout=args.timeout,
    )
    print(f"✅ smart_403: findings={summary.get('findings')} stats={summary.get('stats')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

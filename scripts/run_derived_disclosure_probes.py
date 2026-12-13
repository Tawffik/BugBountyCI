#!/usr/bin/env python3
"""P1a: stage-derived disclosure probes (JS→.map, path→backup siblings).

Budget-capped. Uses classify_info_disclosure_body. Never CONFIRMED.
See docs/INFO_DISCLOSURE_EXECUTION_PLAN.md Phase 2.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Iterable
from urllib.parse import urljoin, urlparse

# Import classifier
_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from classify_info_disclosure_body import classify_fixed_path_body  # noqa: E402
import sys
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import in_scope_url, resolve_target_domain  # noqa: E402
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scope_guard  # noqa: E402

DEFAULT_BUDGET = 120
BACKUP_SUFFIXES = (".bak", ".old", ".orig", "~")
MAP_SUFFIX = ".map"

# High-ROI misconfiguration / disclosure paths (passive GET only). Never CONFIRMED.
# Ordered roughly by historical bug-bounty yield; budget truncates.
MISCONFIG_PATHS = (
    # Credentials / VCS (Nuclei + tips)
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.env.backup",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/.aws/credentials",
    # Nginx alias off-by-slash (Nuclei git-config-nginxoffbyslash)
    "/static../.git/config",
    "/js../.git/config",
    "/assets../.git/config",
    "/images../.git/config",
    "/css../.git/config",
    "/media../.git/config",
    # Spring / debug
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/actuator/configprops",
    "/actuator/mappings",
    "/actuator/heapdump",
    "/actuator/httptrace",
    "/manage/actuator/env",
    "/server-status",
    "/debug/pprof",
    "/debug/vars",
    # API maps
    "/swagger-ui.html",
    "/swagger-ui/index.html",
    "/swagger/v1/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/swagger.json",
    "/api-docs",
    "/openapi.json",
    "/graphql",
    "/graphiql",
    # Config / framework
    "/config.json",
    "/config.yml",
    "/config.properties",
    "/appsettings.json",
    "/appsettings.Development.json",
    "/web.config",
    "/docker-compose.yml",
    "/docker-compose.yaml",
    "/firebase.json",
    "/__/firebase/init.json",
    "/phpinfo.php",
    "/info.php",
    # Backups
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/db.sql",
    "/backup.zip",
    "/site.zip",
    "/www.zip",
    "/.htpasswd",
    "/.DS_Store",
    "/crossdomain.xml",
    "/api/config",
    "/api/v1/config",
    "/.well-known/openid-configuration",
)



def candidates_from_misconfig_hosts(rd: Path, cap: int) -> list[tuple[str, str]]:
    """Build absolute URLs: each live host × high-ROI disclosure paths."""
    bases: list[str] = []
    seen_h: set[str] = set()
    for rel in (
        "live/hostname_targets.txt",
        "live/live.txt",
        "urls/priority_hosts.txt",
    ):
        for line in _lines(rd / rel, limit=200):
            s = line.strip()
            if not s:
                continue
            if s.startswith("http://") or s.startswith("https://"):
                from urllib.parse import urlparse as _up
                h = (_up(s).hostname or "").lower()
                scheme = _up(s).scheme or "https"
            else:
                h = s.split("/")[0].split(":")[0].lower()
                scheme = "https"
            if not h or h in seen_h:
                continue
            seen_h.add(h)
            bases.append(f"{scheme}://{h}")
            if len(bases) >= 40:
                break
        if len(bases) >= 40:
            break
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for base in bases:
        for path in MISCONFIG_PATHS:
            u = base.rstrip("/") + path
            if u in seen:
                continue
            seen.add(u)
            kind = "misconfig_path"
            if path.endswith(".map") or path.endswith(".js"):
                kind = "source_map"
            elif ".env" in path:
                kind = "env_file"
            elif ".git" in path:
                kind = "git_exposure"
            elif "swagger" in path or "api-docs" in path or "openapi" in path:
                kind = "swagger"
            elif "actuator" in path:
                kind = "actuator"
            elif path.endswith((".sql", ".zip", ".bak")):
                kind = "backup"
            out.append((u, kind))
            if len(out) >= cap:
                return out
    return out



def _lines(path: Path, limit: int = 5000) -> list[str]:
    if not path.is_file():
        return []
    out = []
    try:
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s:
                out.append(s)
            if len(out) >= limit:
                break
    except OSError:
        return []
    return out


def _abs_http(u: str) -> bool:
    return u.startswith("http://") or u.startswith("https://")



_SOURCEMAP_URL_RE = __import__("re").compile(
    r"(?://[#@]|/\*)\s*sourceMappingURL\s*=\s*(\S+?)\s*(?:\*/)?\s*$",
    __import__("re").I | __import__("re").M,
)


def candidates_from_sourcemap_comments(rd: Path, cap: int) -> list[tuple[str, str]]:
    """Parse sourceMappingURL from JS bodies; also try sibling .map.

    Methodology: JS recon tips — mapping comment beats blind suffix alone.
    Budget-capped; soft-fail per URL. Never CONFIRMED.
    """
    files = _lines(rd / "js" / "files.txt", limit=400)
    files += _lines(rd / "urls" / "sensitive_files.txt", limit=200)
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    checked = 0
    max_check = min(25, max(5, cap))
    for u in files:
        if not _abs_http(u):
            continue
        path = urlparse(u).path.lower()
        if not path.endswith((".js", ".mjs", ".cjs")):
            continue
        if checked >= max_check:
            break
        checked += 1
        status, _ctype, body = probe(u, timeout=5.0)
        if body:
            window = body[-2000:] if len(body) > 2000 else body
            for m in _SOURCEMAP_URL_RE.finditer(window):
                raw = (m.group(1) or "").strip().strip(chr(39)+chr(34))
                if not raw or raw.startswith("data:"):
                    continue
                if raw.startswith("http://") or raw.startswith("https://"):
                    target = raw
                else:
                    target = urljoin(u, raw)
                if target in seen:
                    continue
                seen.add(target)
                out.append((target, "source_map"))
                if len(out) >= cap:
                    return out
        base = u.split("?", 1)[0]
        target = base + ".map"
        if target not in seen:
            seen.add(target)
            out.append((target, "source_map"))
            if len(out) >= cap:
                return out
    return out


def candidates_from_js(rd: Path, cap: int) -> list[tuple[str, str]]:
    """Return (url, kind) for .map probes."""
    files = _lines(rd / "js" / "files.txt", limit=2000)
    files += _lines(rd / "js_deep" / "linkfinder_urls.txt", limit=1000)
    files += _lines(rd / "urls" / "sensitive_files.txt", limit=1500)
    out: list[tuple[str, str]] = []
    seen = set()
    for u in files:
        if not _abs_http(u):
            continue
        if u.endswith(".map"):
            continue
        if not any(u.endswith(ext) for ext in (".js", ".mjs", ".cjs")):
            # still try if path looks like JS bundle without query
            path = urlparse(u).path.lower()
            if not path.endswith((".js", ".mjs", ".cjs")):
                continue
        base = u.split("?", 1)[0]
        target = base + MAP_SUFFIX
        if target in seen:
            continue
        seen.add(target)
        out.append((target, "source_map"))
        if len(out) >= cap:
            break
    return out


def candidates_from_paths(rd: Path, cap: int) -> list[tuple[str, str]]:
    """Backup siblings for absolute http(s) endpoints/paths with host."""
    raw: list[str] = []
    raw += _lines(rd / "urls" / "priority_high.txt", limit=2500)
    raw += _lines(rd / "urls" / "sensitive_files.txt", limit=2500)
    raw += _lines(rd / "urls" / "juicy.txt", limit=1500)
    raw += _lines(rd / "js" / "endpoints.txt", limit=1500)
    raw += _lines(rd / "js_deep" / "linkfinder_urls.txt", limit=1000)
    # live hosts as prefix for relative paths
    hosts = []
    for h in _lines(rd / "live" / "hostname_targets.txt", limit=80):
        if _abs_http(h):
            hosts.append(h.rstrip("/") + "/")
    abs_urls = [u for u in raw if _abs_http(u)]
    rels = [u for u in raw if u.startswith("/") and not u.startswith("//")]
    for rel in rels[:200]:
        for host in hosts[:15]:
            abs_urls.append(urljoin(host, rel.lstrip("/")))
    out: list[tuple[str, str]] = []
    seen = set()
    for u in abs_urls:
        if not _abs_http(u):
            continue
        p = urlparse(u)
        path = p.path or "/"
        if path.endswith("/") or len(path) < 2:
            continue
        # skip already backup-like
        if any(path.endswith(sfx) or path.endswith(sfx.rstrip("~")) for sfx in (".bak", ".old", ".orig")):
            continue
        for sfx in BACKUP_SUFFIXES:
            if sfx == "~":
                new_path = path + "~"
            else:
                new_path = path + sfx
            target = p._replace(path=new_path, query="", fragment="").geturl()
            if target in seen:
                continue
            seen.add(target)
            out.append((target, "backup_sibling"))
            if len(out) >= cap:
                return out
    return out


def probe(url: str, timeout: float = 6.0) -> tuple[int | None, str, str]:
    req = urllib.request.Request(
        url,
        headers=scope_guard.headers_or_exit(url, {"Accept": "*/*"}),
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            ctype = resp.headers.get("Content-Type", "")
            body = resp.read(8192)
            try:
                text = body.decode("utf-8", errors="replace")
            except Exception:
                text = body.decode("latin-1", errors="replace")
            return int(status), ctype, text
    except urllib.error.HTTPError as e:
        try:
            body = e.read(8192)
            text = body.decode("utf-8", errors="replace")
        except Exception:
            text = ""
        ctype = e.headers.get("Content-Type", "") if e.headers else ""
        return int(e.code), ctype, text
    except Exception as e:
        return None, "", f""


def interesting(disposition: str) -> bool:
    return disposition in ("CONTENT_SUPPORTED", "PATH_LEAD")


def run(rd: Path, budget: int, target: str) -> dict:
    idir = rd / "info_disclosure"
    idir.mkdir(parents=True, exist_ok=True)
    # Priority: live-host misconfig paths first (highest ROI), then JS maps, then backup siblings
    mis_cap = max(35, (budget * 3) // 5)
    map_cap = max(15, budget // 5)
    sm_cap = max(10, budget // 6)
    bak_cap = max(5, budget - mis_cap - map_cap - sm_cap)
    # FUEL-first: prior content/sensitive URLs as misconfig-kind probes
    fuel_cands: list[tuple[str, str]] = []
    for rel in ("fuel/sensitive_paths.txt", "fuel/403.txt"):
        fp = rd / rel
        if not fp.is_file():
            continue
        for line in fp.read_text(encoding="utf-8", errors="replace").splitlines():
            u = line.strip().split()[0] if line.strip() else ""
            if u.startswith("http"):
                fuel_cands.append((u, "fuel_priority"))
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
            u = str((o or {}).get("url") or "")
            if u.startswith("http"):
                fuel_cands.append((u, "fuel_content_lead"))

    cands = (
        fuel_cands
        + candidates_from_misconfig_hosts(rd, mis_cap)
        + candidates_from_sourcemap_comments(rd, sm_cap)
        + candidates_from_js(rd, map_cap)
        + candidates_from_paths(rd, bak_cap)
    )
    # P0 Scope Firewall
    cands = [(u, k) for u, k in cands if in_scope_url(u, target)]
    # de-dupe preserve order
    seen = set()
    ordered = []
    for u, k in cands:
        if u in seen:
            continue
        seen.add(u)
        ordered.append((u, k))
    cands = ordered[:budget]

    results = []
    map_hits: list[str] = []
    bak_hits: list[str] = []
    misconfig_hits: list[str] = []

    for url, kind in cands:
        status, ctype, body = probe(url)
        path_hint = urlparse(url).path if url else kind
        clf = classify_fixed_path_body(
            path_hint if kind != "source_map" else path_hint + ".map",
            body if status is not None else None,
            status_code=status,
            content_type=ctype,
            body_truncated=True,
        )
        disp = clf.get("disposition") or "INCONCLUSIVE"
        row = {
            "schema": "bugbountyci.derived_disclosure_probe.v1",
            "url": url,
            "kind": kind,
            "status": status,
            "content_type": ctype[:80] if ctype else "",
            "disposition": disp,
            "confidence": clf.get("confidence"),
            "reasons": clf.get("reasons") or [],
            "never_confirmed": True,
            "target": target,
        }
        results.append(row)
        # Record content-supported or strong map JSON
        if kind == "source_map" and status and 200 <= status < 400:
            if disp == "CONTENT_SUPPORTED" or (
                body and ("\"mappings\"" in body or body.strip().startswith("{") and "version" in body[:200])
            ):
                map_hits.append(url)
                row["disposition"] = row.get("disposition") or "CONTENT_SUPPORTED"
        if kind == "backup_sibling" and disp == "CONTENT_SUPPORTED":
            bak_hits.append(f"[DERIVED-BACKUP] {url} ({disp})")
        if kind in ("misconfig_path", "env_file", "git_exposure", "swagger", "actuator", "backup") and disp == "CONTENT_SUPPORTED":
            misconfig_hits.append(url)
            # Promote strong content to easy-wins style lead file
            lead_f = idir / "misconfig_content_hits.txt"
            with lead_f.open("a", encoding="utf-8") as fh:
                fh.write(url + chr(9) + kind + chr(9) + str(disp) + chr(10))

    out_jsonl = idir / "derived_probes.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    # Append map hits
    sm_dir = rd / "source_maps"
    sm_dir.mkdir(parents=True, exist_ok=True)
    sm_file = sm_dir / "found.txt"
    existing = set(_lines(sm_file, limit=10000))
    with sm_file.open("a", encoding="utf-8") as fh:
        for u in map_hits:
            if u not in existing:
                fh.write(u + "\n")

    bak_file = idir / "backup_files.txt"
    with bak_file.open("a", encoding="utf-8") as fh:
        for line in bak_hits:
            fh.write(line + "\n")

    summary = {
        "schema": "bugbountyci.derived_disclosure_summary.v1",
        "budget": budget,
        "planned": len(cands),
        "probed": len(results),
        "map_hits": len(map_hits),
        "backup_content_hits": len(bak_hits),
        "misconfig_content_hits": len(misconfig_hits),
        "by_disposition": {},
        "note": "Derived probes only; never CONFIRMED. HTML/WAF dispositions are noise.",
    }
    for r in results:
        d = r.get("disposition") or "?"
        summary["by_disposition"][d] = summary["by_disposition"].get(d, 0) + 1

    (idir / "derived_probes_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    phase = {
        "schema": "bugbountyci.phase.v1",
        "phase": "derived_disclosure",
        "status": "ok",
        "detail": f"probed={summary['probed']} map={summary['map_hits']} bak={summary['backup_content_hits']} misconfig={summary.get('misconfig_content_hits',0)}",
        "counts": {
            "probed": summary["probed"],
            "map_hits": summary["map_hits"],
            "backup_content_hits": summary["backup_content_hits"],
            "misconfig_content_hits": summary.get("misconfig_content_hits", 0),
        },
    }
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases" / "derived_disclosure.json").write_text(
        json.dumps(phase, indent=2) + "\n", encoding="utf-8"
    )

    # Data-flow provenance for operators / benchmarks
    flow = {
        "schema": "bugbountyci.exposure_dataflow.v1",
        "stage": "derived_disclosure",
        "inputs": [
            "live/hostname_targets.txt",
            "live/live.txt",
            "js/files.txt",
            "urls/sensitive_files.txt",
            "urls/priority_high.txt",
            "urls/juicy.txt",
            "js_deep/linkfinder_urls.txt",
        ],
        "outputs": [
            "info_disclosure/derived_probes.jsonl",
            "info_disclosure/derived_probes_summary.json",
            "info_disclosure/misconfig_content_hits.txt",
            "source_maps/found.txt",
        ],
        "budget": budget,
        "probed": summary["probed"],
        "content_supported": summary.get("by_disposition", {}).get("CONTENT_SUPPORTED", 0),
        "misconfig_content_hits": summary.get("misconfig_content_hits", 0),
        "map_hits": summary.get("map_hits", 0),
        "never_confirmed": True,
    }
    (rd / "meta" / "exposure_dataflow_derived.json").write_text(
        __import__("json").dumps(flow, indent=2) + "\n", encoding="utf-8"
    )

    print(json.dumps({"ok": True, **{k: summary[k] for k in ("probed", "map_hits", "backup_content_hits", "misconfig_content_hits", "by_disposition") if k in summary}}))
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--budget", type=int, default=int(os.environ.get("DERIVED_DISCLOSURE_BUDGET", DEFAULT_BUDGET)))
    args = ap.parse_args()
    rd = Path(args.results_dir)
    if not rd.is_dir():
        print(json.dumps({"ok": False, "error": "results_dir missing"}))
        return 0
    run(rd, max(5, min(args.budget, 120)), args.target or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

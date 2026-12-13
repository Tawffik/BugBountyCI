#!/usr/bin/env python3
"""Wayback / historical URLs → important file extensions → live status 200|404.

Purpose (operator request):
  ADDITIONAL stage (does not disable archive_sensitive / derived / exposure_feed).
  From archive URL sets, keep paths with high-value extensions/names including
  office/docs (pdf/doc/xls/csv), backups, configs, maps, keys; probe live;
  retain 200 and 404; extract content leads from 200 bodies.

Never CONFIRMED. Scope fail-closed. Budget-capped.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.scope import in_scope_url  # noqa: E402
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import scope_guard  # noqa: E402

try:
    from scripts.classify_info_disclosure_body import classify_fixed_path_body
except Exception:
    try:
        sys.path.insert(0, str(_ROOT / "scripts"))
        from classify_info_disclosure_body import classify_fixed_path_body  # type: ignore
    except Exception:
        def classify_fixed_path_body(path, body=None, **kwargs):  # type: ignore
            return {
                "disposition": "PATH_LEAD" if body is None else "INCONCLUSIVE",
                "is_content_supported": False,
                "reasons": ["classifier_unavailable"],
                "never_confirmed": True,
            }

# Important extensions & path markers (ADDITIONAL stage — does not replace
# archive_sensitive / derived_disclosure / exposure_feed).
# Families: secrets/config, backups, archives, source maps, cloud/k8s,
# office/docs (pdf/doc/xls/csv...), dumps/logs, keys/certs, VCS, debug panels.
EXT_RE = re.compile(
    r"(?i)\.("
    # secrets / env / config
    r"env|env\.[a-z0-9_\-]+|"
    r"ini|cfg|conf|config|properties|toml|plist|"
    # data dumps / db
    r"sql|sqlite|db|mdb|dump|rdb|"
    # backups / editor residue
    r"bak|backup|old|orig|copy|save|swp|swo|tmp|temp|dist|"
    r"php~|asp~|aspx~|jsp~|"
    # archives
    r"zip|rar|7z|tar|tgz|gz|bz2|xz|"
    # source maps / frontend leak
    r"map|js\.map|css\.map|"
    # structured config / API
    r"json|ya?ml|xml|wsdl|xsd|"
    # docs / office / sheets (Wayback often exposes internal docs)
    r"pdf|doc|docx|xls|xlsx|xlsm|csv|tsv|odt|ods|rtf|ppt|pptx|"
    # logs / text exports
    r"log|txt|out|err|"
    # keys / certs
    r"pem|key|p12|pfx|crt|cer|der|jks|keystore|"
    # source / package leaks
    r"py|rb|java|go|rs|php|asp|aspx|jsp|cs|"
    r"git/config|git/HEAD|gitignore|gitattributes|"
    r"htpasswd|htaccess|DS_Store|"
    r"docker-compose\.ya?ml|kubeconfig|"
    r"aws/credentials|bash_history|sh_history|zsh_history|"
    r"npmrc|yarnrc|netrc|pgpass|my\.cnf"
    r")(\?|#|$|/)"
)
NAME_RE = re.compile(
    r"(?i)/(?:"
    r"\.env(?:\.[a-z0-9_\-]+)?|"
    r"\.git(?:/|$)|"
    r"backup(?:s)?(?:/|$)|"
    r"phpinfo(?:\.php)?|"
    r"actuator/(?:env|health|mappings|heapdump|configprops|beans)|"
    r"swagger(?:-ui)?|api-docs|openapi(?:\.json|\.ya?ml)?|"
    r"wp-config\.php|web\.config|"
    r"id_rsa|id_dsa|authorized_keys|"
    r"credentials(?:\.json|\.xml|\.txt)?|"
    r"secrets?(?:\.json|\.ya?ml|\.txt)?|"
    r"\.aws/credentials|"
    r"server-status|server-info|"
    r"elmah\.axd|trace\.axd|"
    r"graphql|"
    r"debug(?:/|$)|"
    r"adminer|phpmyadmin|"
    r"thumbs\.db|"
    r"crossdomain\.xml|clientaccesspolicy\.xml"
    r")"
)

SOURCES = (
    "urls/waymore.txt",
    "urls/wayback.txt",
    "urls/wayback_js.txt",
    "urls/surface_historical_interesting.txt",
    "urls/gau.txt",
    "urls/all.txt",  # last resort, still filtered by EXT
)



def _lines(path: Path, limit: int) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    with path.open(encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            s = line.strip()
            if s and not s.startswith("#"):
                out.append(s)
    return out


def _is_important(url: str) -> bool:
    try:
        path = urlparse(url).path or ""
    except Exception:
        path = url
    return bool(EXT_RE.search(path) or NAME_RE.search(path) or EXT_RE.search(url))


def _normalize(url: str) -> str:
    try:
        p = urlparse(url.strip())
        if p.scheme not in ("http", "https"):
            return ""
        # drop fragment; keep query (backup.php?id=1 can matter)
        return urlunparse((p.scheme, p.netloc.lower(), p.path or "/", "", p.query, ""))
    except Exception:
        return ""


def _probe(url: str, timeout: float = 8.0) -> dict[str, Any]:
    req = urllib.request.Request(url, headers=scope_guard.headers_or_exit(url, {"Accept": "*/*"}), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", None) or resp.getcode())
            ctype = resp.headers.get("Content-Type", "")
            body = resp.read(8192).decode("utf-8", errors="replace")
            return {"status": status, "content_type": ctype, "body": body, "error": None}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(4096).decode("utf-8", errors="replace")
        except Exception:
            pass
        ctype = e.headers.get("Content-Type", "") if e.headers else ""
        return {"status": int(e.code), "content_type": ctype, "body": body, "error": f"http_{e.code}"}
    except Exception as e:
        return {"status": None, "content_type": "", "body": "", "error": type(e).__name__}


def collect_candidates(rd: Path, target: str, pool_cap: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    per_file = max(5000, pool_cap * 20)
    for rel in SOURCES:
        for raw in _lines(rd / rel, limit=per_file):
            if not _is_important(raw):
                continue
            u = _normalize(raw)
            if not u or u in seen:
                continue
            if target and not in_scope_url(u, target):
                continue
            seen.add(u)
            out.append(u)
            if len(out) >= pool_cap:
                return out
    # Prefer shorter paths (often root configs)
    out.sort(key=lambda x: (len(urlparse(x).path or ""), x))
    return out


def run(rd: Path, target: str, budget: int) -> dict[str, Any]:
    pool = collect_candidates(rd, target, pool_cap=max(budget * 15, 300))
    planned = pool[: max(1, budget)]

    rows: list[dict[str, Any]] = []
    keep_200: list[str] = []
    keep_404: list[str] = []
    content_supported: list[str] = []
    by_status: Counter[str] = Counter()
    by_disp: Counter[str] = Counter()

    for url in planned:
        pr = _probe(url)
        status = pr.get("status")
        by_status[str(status)] += 1
        path = urlparse(url).path or "/"
        row: dict[str, Any] = {
            "url": url,
            "path": path,
            "status": status,
            "error": pr.get("error"),
            "content_type": (pr.get("content_type") or "")[:120],
            "never_confirmed": True,
            "source": "wayback_important_ext",
        }
        if status in (200, 404):
            if status == 200:
                keep_200.append(url)
                clf = classify_fixed_path_body(
                    path, pr.get("body") or "", content_type=pr.get("content_type")
                )
                row["disposition"] = clf.get("disposition")
                row["is_content_supported"] = bool(clf.get("is_content_supported"))
                row["reasons"] = (clf.get("reasons") or [])[:6]
                by_disp[str(clf.get("disposition"))] += 1
                if clf.get("is_content_supported"):
                    content_supported.append(url)
                    row["body_snippet"] = (pr.get("body") or "")[:400]
            else:
                keep_404.append(url)
                row["disposition"] = "HISTORICAL_404"
                row["is_content_supported"] = False
                row["reasons"] = ["archive_path_not_live_404"]
                by_disp["HISTORICAL_404"] += 1
            rows.append(row)
        # other statuses dropped from keep lists but counted in by_status

    out_dir = rd / "info_disclosure"
    out_dir.mkdir(parents=True, exist_ok=True)
    urls_dir = rd / "urls"
    urls_dir.mkdir(parents=True, exist_ok=True)

    (urls_dir / "wayback_important_ext_candidates.txt").write_text(
        "\n".join(pool[:5000]) + ("\n" if pool else ""), encoding="utf-8"
    )
    (urls_dir / "wayback_important_200.txt").write_text(
        "\n".join(keep_200) + ("\n" if keep_200 else ""), encoding="utf-8"
    )
    (urls_dir / "wayback_important_404.txt").write_text(
        "\n".join(keep_404) + ("\n" if keep_404 else ""), encoding="utf-8"
    )
    (urls_dir / "wayback_important_content_supported.txt").write_text(
        "\n".join(content_supported) + ("\n" if content_supported else ""), encoding="utf-8"
    )

    jsonl = out_dir / "wayback_important_ext_probes.jsonl"
    with jsonl.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    summary = {
        "schema": "bugbountyci.wayback_important_ext.v1",
        "target": target,
        "budget": budget,
        "pool_matched": len(pool),
        "probed": len(planned),
        "kept_200": len(keep_200),
        "kept_404": len(keep_404),
        "content_supported": len(content_supported),
        "by_status": dict(by_status),
        "by_disposition": dict(by_disp),
        "never_confirmed": True,
        "note": (
            "Filters historical/passive URLs by important extensions; "
            "keeps live 200 and 404 only. CONTENT_SUPPORTED is a lead, not a vuln."
        ),
    }
    (out_dir / "wayback_important_ext_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (rd / "meta").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "wayback_important_ext.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases" / "wayback_important_ext.json").write_text(
        json.dumps(
            {
                "schema": "bugbountyci.phase.v1",
                "phase": "wayback_important_ext",
                "status": "ok",
                "counts": {
                    "pool": len(pool),
                    "probed": len(planned),
                    "status_200": len(keep_200),
                    "status_404": len(keep_404),
                    "content_supported": len(content_supported),
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Probe important Wayback file extensions (200/404)")
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--budget", type=int, default=80)
    args = ap.parse_args()
    summary = run(Path(args.results_dir), args.target.strip().lower(), max(5, min(args.budget, 200)))
    print(json.dumps({k: summary[k] for k in (
        "pool_matched", "probed", "kept_200", "kept_404", "content_supported", "never_confirmed"
    )}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

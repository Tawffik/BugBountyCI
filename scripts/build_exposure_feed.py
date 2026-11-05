#!/usr/bin/env python3
"""Cross-stage exposure feed — methodology: archive/JS/live → sensitive URL board.

Industry pattern (YesWeHack/wayback recon, BB pipelines):
  harvest URLs → filter high-value extensions/paths → feed live disclosure probes.

Writes:
  urls/sensitive_files.txt
  urls/juicy.txt  (merged, capped)
  meta/exposure_feed.json
Never CONFIRMED. Scope-filtered when TARGET known.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
try:
    from pipeline.scope import in_scope_url, resolve_target_domain
except Exception:  # pragma: no cover
    def in_scope_url(u, t, **k):  # type: ignore
        return True
    def resolve_target_domain(rd=None, **k):  # type: ignore
        return os.environ.get("TARGET")

SENS_EXT = re.compile(
    r"(?i)\.(env|git|bak|old|orig|sql|zip|tar|gz|7z|rar|map|cfg|conf|config|ini|yml|yaml|log|pem|key|"
    r"DS_Store|htpasswd|htaccess)(\?|$|/)"
)
SENS_PATH = re.compile(
    r"(?i)(/\.env|/\\.git|/backup|/phpinfo|/actuator|/swagger|/api-docs|/openapi|/graphql|"
    r"/server-status|/metrics|/debug|/admin|/internal|/config\.json|/web\.config|"
    r"/\.aws|/credentials|/dump|/database|/wp-config|/storage/logs)"
)
BUCKET_HINT = re.compile(
    r"(?i)(s3[.\-]amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|"
    r"r2\.cloudflarestorage\.com|digitaloceanspaces\.com)"
)
JS_SECRETISH = re.compile(
    r"(?i)(api[_-]?key|secret|password|token|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20})"
)

SOURCES = (
    "urls/all.txt",
    "urls/priority_high.txt",
    "urls/wayback.txt",
    "urls/gau.txt",
    "urls/waymore.txt",
    "urls/juicy.txt",
    "urls/sensitive_files.txt",
    "js/files.txt",
    "js/endpoints.txt",
    "js/secrets_high.txt",
    "js_deep/linkfinder_urls.txt",
    "live/hostname_targets.txt",
    "live/cloud_buckets.txt",
    "source_maps/found.txt",
)


def _lines(path: Path, limit: int = 100_000) -> list[str]:
    if not path.is_file():
        return []
    out = []
    try:
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip().split()[0] if ln.strip() else ""
            if s:
                out.append(s)
            if len(out) >= limit:
                break
    except OSError:
        return []
    return out


def _interesting(u: str) -> str | None:
    """Return bucket tag if URL is disclosure-relevant."""
    if not u or len(u) > 400:
        return None
    low = u.lower()
    if SENS_EXT.search(u) or SENS_PATH.search(u):
        return "path_or_ext"
    if BUCKET_HINT.search(u):
        return "cloud"
    if u.endswith((".js", ".mjs", ".cjs")) or ".js?" in low:
        return "js"
    if JS_SECRETISH.search(u) and u.startswith("http"):
        return "secretish_url"
    # relative sensitive path
    if u.startswith("/") and SENS_PATH.search(u):
        return "rel_path"
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--cap", type=int, default=5000)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    target = (args.target or resolve_target_domain(str(rd)) or os.environ.get("TARGET") or "").strip()

    tagged: dict[str, str] = {}
    by_source: dict[str, int] = {}
    for rel in SOURCES:
        rows = _lines(rd / rel)
        by_source[rel] = len(rows)
        for u in rows:
            tag = _interesting(u)
            if not tag:
                continue
            # absolutize relative paths against live hosts later
            if u.startswith("http://") or u.startswith("https://"):
                if target and not in_scope_url(u, target, fail_closed=True):
                    # allow cloud third-party hosts through as cloud tag for passive desk only
                    if tag != "cloud":
                        continue
                tagged.setdefault(u, tag)
            elif u.startswith("/"):
                tagged.setdefault(u, tag)

    # Expand relative paths onto live hosts (methodology: path from archive × live host)
    live_bases = []
    for line in _lines(rd / "live" / "hostname_targets.txt", 60) + _lines(rd / "live" / "live.txt", 60):
        if line.startswith("http"):
            live_bases.append(line.rstrip("/"))
        else:
            live_bases.append("https://" + line.split("/")[0])
        if len(live_bases) >= 40:
            break
    expanded = {}
    for u, tag in list(tagged.items()):
        if u.startswith("/"):
            for base in live_bases[:25]:
                abs_u = base.rstrip("/") + u
                if target and not in_scope_url(abs_u, target, fail_closed=True):
                    continue
                expanded.setdefault(abs_u, tag)
        else:
            expanded[u] = tag
    tagged = expanded

    # Prefer shorter sensitive absolute URLs
    ranked = sorted(tagged.keys(), key=lambda x: (0 if tagged[x] in ("path_or_ext", "cloud") else 1, len(x), x))
    ranked = ranked[: max(50, args.cap)]

    urls_dir = rd / "urls"
    urls_dir.mkdir(parents=True, exist_ok=True)
    sens_path = urls_dir / "sensitive_files.txt"
    juicy_path = urls_dir / "juicy.txt"

    # Merge with existing juicy (keep prior + new)
    prior_juicy = set(_lines(juicy_path, 20_000))
    for u in ranked:
        prior_juicy.add(u)
    juicy_sorted = sorted(prior_juicy, key=len)[: max(args.cap, 3000)]

    sens_path.write_text("\n".join(ranked) + ("\n" if ranked else ""), encoding="utf-8")
    juicy_path.write_text("\n".join(juicy_sorted) + ("\n" if juicy_sorted else ""), encoding="utf-8")

    # Cloud-only board for cloud engine
    cloud_urls = [u for u in ranked if tagged.get(u) == "cloud" or BUCKET_HINT.search(u or "")]
    live = rd / "live"
    live.mkdir(parents=True, exist_ok=True)
    (live / "cloud_buckets.txt").write_text("\n".join(cloud_urls[:200]) + ("\n" if cloud_urls else ""), encoding="utf-8")

    summary = {
        "schema": "bugbountyci.exposure_feed.v1",
        "target": target or None,
        "sources_scanned": by_source,
        "sensitive_count": len(ranked),
        "juicy_count": len(juicy_sorted),
        "cloud_hint_count": len(cloud_urls),
        "by_tag": {},
        "note": "Cross-stage feed for disclosure/dorking/cloud. Never CONFIRMED.",
    }
    for u in ranked:
        t = tagged.get(u, "?")
        summary["by_tag"][t] = summary["by_tag"].get(t, 0) + 1

    meta = rd / "meta"
    meta.mkdir(parents=True, exist_ok=True)
    (meta / "exposure_feed.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (meta / "phases").mkdir(parents=True, exist_ok=True)
    (meta / "phases" / "exposure_feed.json").write_text(
        json.dumps({
            "phase": "exposure_feed",
            "status": "ok",
            "detail": f"sensitive={len(ranked)} juicy={len(juicy_sorted)} cloud={len(cloud_urls)}",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"ok": True, "sensitive": len(ranked), "juicy": len(juicy_sorted), "cloud": len(cloud_urls)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Classify disclosure backups: first_party | cdn | third_party (P1).

First-party = authorized apex/subdomain only (pipeline.scope).
CDN = res/media/static hosts (often customer media on CDN brands).
Third-party / unknown = quarantine — never treated as first_party.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import in_scope_host  # noqa: E402

CDN_HOST = re.compile(
    r"(^|\.)(res|media|static|cdn|images|assets|uploads)\.",
    re.I,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    rd = Path(args.results_dir)
    out = rd / "info_disclosure"
    out.mkdir(parents=True, exist_ok=True)
    target = (args.target or "").strip()

    first_party: list[str] = []
    cdn_noise: list[str] = []
    third_party: list[str] = []
    bak = out / "backup_files.txt"
    if bak.is_file():
        for line in bak.read_text(errors="replace").splitlines():
            u = line.strip()
            if not u:
                continue
            raw = u.split("] ", 1)[-1].split(" (", 1)[0].strip()
            try:
                host = (urlparse(raw if "://" in raw else "https://" + raw).hostname or "").lower()
            except Exception:
                host = ""
            is_cdn = bool(CDN_HOST.search(host or "")) or (host or "").startswith("res.")
            if host and in_scope_host(host, target) and not is_cdn:
                first_party.append(u)
            elif is_cdn:
                cdn_noise.append(u)
            else:
                third_party.append(u)

    (out / "backup_first_party.txt").write_text("\n".join(first_party) + ("\n" if first_party else ""), encoding="utf-8")
    (out / "backup_cdn_public_assets.txt").write_text("\n".join(cdn_noise) + ("\n" if cdn_noise else ""), encoding="utf-8")
    (out / "backup_third_party.txt").write_text("\n".join(third_party) + ("\n" if third_party else ""), encoding="utf-8")
    summary = {
        "schema": "bugbountyci.disclosure_lead_class.v1",
        "backup_first_party": len(first_party),
        "backup_cdn_public_assets": len(cdn_noise),
        "backup_third_party": len(third_party),
        "note": "First-party = in-scope non-CDN only. CDN and third-party are not app backup proof.",
    }
    (out / "disclosure_lead_class.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

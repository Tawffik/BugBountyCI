#!/usr/bin/env python3
"""Split disclosure leads: first-party sensitive vs CDN customer media noise.

#194/#196: res.cloudinary.com/.../*.zip is often *customer* public media, not
target backup of cloudinary.com app — mark CDN_PUBLIC_ASSET so Desk/Hunter
do not treat volume as impact.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlparse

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
    target = (args.target or "").lower().strip()
    base = target.split(".")[0] if target else ""

    first_party: list[str] = []
    cdn_noise: list[str] = []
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
            is_cdn = bool(CDN_HOST.search(host or "")) or host.startswith("res.")
            # first-party: apex/admin/console/api of target
            fp = False
            if target and host:
                if host == target or host.endswith("." + target):
                    if not host.startswith("res."):
                        fp = True
                if base and host.startswith(base) and "cloudinary" in host and not host.startswith("res."):
                    fp = True
            if is_cdn and not fp:
                cdn_noise.append(u)
            else:
                first_party.append(u)

    (out / "backup_first_party.txt").write_text("\n".join(first_party) + ("\n" if first_party else ""), encoding="utf-8")
    (out / "backup_cdn_public_assets.txt").write_text("\n".join(cdn_noise) + ("\n" if cdn_noise else ""), encoding="utf-8")
    summary = {
        "schema": "bugbountyci.disclosure_lead_class.v1",
        "backup_first_party": len(first_party),
        "backup_cdn_public_assets": len(cdn_noise),
        "note": "CDN public media ≠ app backup exposure. Review first_party first.",
    }
    (out / "disclosure_lead_class.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

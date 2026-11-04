#!/usr/bin/env python3
"""Rewrite pipeline_health.md Overall from engine_health.overall.

pipeline_health.md (and the first GITHUB_STEP_SUMMARY append) are written
before write_pipeline_exports.py computes the authoritative overall. Without
this sync, MD/summary can stay HEALTHY while engine_health.overall is DEGRADED
(observed on Zero Track #167).

After exports, call this script so MD + optional Step Summary note match JSON.

Does not change SI→Hunter, caps, or scanner inventory.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

LABEL = {
    "OK": "\U0001f7e2 HEALTHY",
    "DEGRADED": "\U0001f7e1 DEGRADED \u2014 see engine_health / flags",
    "DEGRADED_ENGINE": "\U0001f7e1 DEGRADED_ENGINE \u2014 see engine_health / flags",
    "BROKEN": "\U0001f534 BROKEN \u2014 critical stage failure",
    "PARTIAL": "\U0001f7e1 PARTIAL",
}


def sync(results_dir: str) -> int:
    rd = Path(results_dir)
    eh_path = rd / "meta" / "engine_health.json"
    md_path = rd / "meta" / "pipeline_health.md"
    if not eh_path.is_file():
        print("[health-sync] skip: missing engine_health.json")
        return 0
    try:
        eh = json.loads(eh_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print(f"[health-sync] skip: bad engine_health: {e}")
        return 0

    overall = str(eh.get("overall") or "OK").strip()
    # Normalize emoji / human labels sometimes written into overall
    ou = overall.upper()
    if "BROKEN" in ou:
        key = "BROKEN"
    elif "DEGRADED_ENGINE" in ou:
        key = "DEGRADED_ENGINE"
    elif "DEGRADED" in ou or "PARTIAL" in ou:
        key = "DEGRADED" if "DEGRADED" in ou else "PARTIAL"
    elif "OK" in ou or "HEALTHY" in ou:
        key = "OK"
    else:
        key = overall if overall in LABEL else "DEGRADED"

    label = LABEL.get(key, key)

    if md_path.is_file():
        md = md_path.read_text(encoding="utf-8", errors="replace")
        md2, n = re.subn(r"(## Overall:\s*).*", r"\1" + label, md, count=1)
        if n:
            md_path.write_text(md2, encoding="utf-8")
            print(f"[health-sync] MD Overall → {label} (engine_health.overall={overall})")
        else:
            print("[health-sync] no Overall line found in pipeline_health.md")
    else:
        print("[health-sync] skip MD: missing pipeline_health.md")

    # Authoritative post-export note on the Actions run page (append-only)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write("\n### Post-export health (authoritative)\n\n")
                fh.write(f"**engine_health.overall:** `{overall}` → **{label}**\n\n")
                flags = eh.get("flags") or []
                if flags:
                    fh.write("**Flags (sample):**\n")
                    for f in list(flags)[:12]:
                        fh.write(f"- {f}\n")
                    fh.write("\n")
                fh.write(
                    "_Prefer this block over any earlier Overall line if they differ "
                    "(exports + phase enrich run after the first health MD write)._\n\n"
                )
            print(f"[health-sync] appended post-export note to GITHUB_STEP_SUMMARY")
        except OSError as e:
            print(f"[health-sync] step summary skip: {e}")

    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: sync_pipeline_health_md.py <results_dir>", file=sys.stderr)
        return 2
    return sync(sys.argv[1])


if __name__ == "__main__":
    raise SystemExit(main())

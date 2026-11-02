#!/usr/bin/env python3
"""Post-recon integration quality check (Q2–Q7 style). LEAD honesty, not bounty.

Writes meta/integration_quality.json and meta/phases/integration_quality.json.
Does not fail the job; surfaces WARN when priority filter or feeds look broken.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        j = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        return j if isinstance(j, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _lines(path: Path) -> int:
    if not path.is_file():
        return 0
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    meta = rd / "meta"
    meta.mkdir(parents=True, exist_ok=True)
    (meta / "phases").mkdir(parents=True, exist_ok=True)

    checks: list[dict[str, Any]] = []
    verdict = "OK"

    stats = _load(meta / "url_filter_stats.json")
    if not stats:
        checks.append({"id": "Q2_url_filter", "status": "MISS", "detail": "url_filter_stats.json missing"})
        verdict = "WARN"
    else:
        scanned = int(stats.get("unique_urls_scanned") or 0)
        high = int(stats.get("priority_high") or 0)
        inv = int(stats.get("priority_inventory") or 0)
        ratio = (high / scanned) if scanned else 0.0
        ok = scanned == 0 or (ratio <= 0.85 and (inv > 0 or high < scanned))
        checks.append(
            {
                "id": "Q2_url_filter",
                "status": "OK" if ok else "FAIL",
                "detail": f"high={high} scanned={scanned} ratio={ratio:.3f} inventory={inv}",
            }
        )
        if not ok:
            verdict = "FAIL"

    ports_n = _lines(rd / "live" / "ports.txt")
    services_n = _lines(rd / "live" / "services.jsonl")
    if ports_n == 0:
        checks.append({"id": "Q3_services", "status": "SKIP", "detail": "no ports"})
    elif services_n > 0:
        checks.append({"id": "Q3_services", "status": "OK", "detail": f"services_rows={services_n}"})
    else:
        checks.append({"id": "Q3_services", "status": "WARN", "detail": "ports non-empty but services.jsonl empty"})
        if verdict == "OK":
            verdict = "WARN"

    tls = _load(meta / "tls_san_summary.json") or _load(meta / "tls_absorb_summary.json")
    if tls:
        checks.append({"id": "Q4_tls", "status": "OK", "detail": str(tls.get("mode") or tls)[:120]})
    else:
        checks.append({"id": "Q4_tls", "status": "MISS", "detail": "no tls_san/absorb summary"})
        if verdict == "OK":
            verdict = "WARN"

    gh = _load(rd / "github_exposure" / "summary.json")
    dork = _load(rd / "dorking" / "summary.json")
    ps = (gh or {}).get("provider_status") or (dork or {}).get("provider_status") or "ABSENT"
    checks.append(
        {
            "id": "Q5_github_dork",
            "status": "OK" if ps in ("OK", "EMPTY_VALID", "RATE_LIMIT", "ERROR", "NOT_CONFIGURED") else "WARN",
            "detail": f"provider_status={ps}",
        }
    )

    op = _load(rd / "smart-fuzzing" / "operator_summary.json")
    if op:
        checks.append({"id": "Q7_operator_summary", "status": "OK", "detail": str(op.get("pipeline_state"))})
    else:
        checks.append({"id": "Q7_operator_summary", "status": "MISS", "detail": "operator_summary missing (may run later)"})

    report = {
        "schema": "bugbountyci.integration_quality.v1",
        "verdict": verdict,
        "checks": checks,
        "note": "Integration quality vs Q-bar in ENGINEERING_LEDGER — not vulnerability confirmation.",
    }
    (meta / "integration_quality.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (meta / "phases" / "integration_quality.json").write_text(
        json.dumps({"phase": "integration_quality", "status": verdict, "detail": checks[:3]}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"verdict": verdict, "checks": len(checks)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

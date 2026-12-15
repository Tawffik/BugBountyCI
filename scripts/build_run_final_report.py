#!/usr/bin/env python3
"""Aggregate existing triage/meta into a single operator final_report.md.

Does not invent findings. Reads artifacts only. SI→Hunter remains OFF.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path


def _read(path: Path, limit: int = 200_000) -> str:
    if not path.is_file():
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _jload(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def run_state(phase_health: dict, phase_failures: list, engine_health_overall) -> tuple:
    """The one word for this run, and the sentence that goes with it.

    Until 2026-12-15 a run carried three different words for one state: the workflow conclusion `failure` (a phase gate
    tripped by a timed-out passive tool), `meta/pipeline_health.md` "Overall: BROKEN", and `engine_health: BROKEN` in
    the final report. None of them said the true thing - the scan completed, the collection was incomplete - so a
    reader had to hold three records and reconcile them.
    """
    # Two shapes carry the same fact: `meta/engine_health.json` holds `phases` as {name: {status, ...}} and
    # `run_meta.json` holds `phase_health` as {name: "STATUS"}. Normalising here is the difference between reading the
    # record and reading a field that happens to be absent - an absent field answers NOT_RUN for a run that ran.
    normalised = {}
    for name, value in (phase_health or {}).items():
        status = value.get("status") if isinstance(value, dict) else value
        normalised[name] = str(status or "").upper()
    if not normalised:
        return "NOT_RUN", "no phase recorded a result, so this run measured nothing"
    # EMPTY and NOT_CONFIGURED are gaps for the same reason: run 49587074035's engine_health carries 3 EMPTY, 2
    # NOT_CONFIGURED, 3 PARTIAL and 1 NOT_RUN phase, and a run with those is not a run whose collection was complete.
    gap_words = ("ERROR", "NOT_RUN", "EMPTY", "NOT_CONFIGURED", "PARTIAL")
    gaps = [name for name, value in sorted(normalised.items()) if value in gap_words]
    failed = [line for line in phase_failures if line.strip()]
    if gaps or failed:
        named = ", ".join(gaps) if gaps else "a phase reported its own failure"
        extra = f" ({len(failed)} phase failure(s) recorded, first: {failed[0].strip()})" if failed else ""
        return ("COMPLETED_WITH_COLLECTION_GAPS",
                f"the scan completed and the collection was incomplete: {named} did not collect{extra}. "
                f"Read a zero here as a gap in collection, not as an empty target.")
    return "COMPLETED", "the scan completed and every phase that ran produced its records"


def build(results_dir: str, target: str = "") -> dict:
    rd = Path(results_dir)
    triage = rd / "triage"
    meta = rd / "meta"
    det = rd / "detection"

    eh = _jload(meta / "engine_health.json") or {}
    metrics = _jload(det / "metrics.json") or {}
    overall = (metrics.get("overall") or {}) if isinstance(metrics, dict) else {}
    qg = _jload(triage / "QUALITY_GATE.json") or {}

    phase_health = eh.get("phase_health") if isinstance(eh, dict) else {}
    if not phase_health and isinstance(eh, dict):
        phase_health = eh.get("phases") or {}
    phase_health = phase_health if isinstance(phase_health, dict) else {}
    pf = meta / "phase_failures.txt"
    phase_failures = pf.read_text(encoding="utf-8", errors="replace").splitlines() if pf.is_file() else []
    _state = run_state(phase_health, phase_failures, eh.get("overall") if isinstance(eh, dict) else None)

    scope_rejected = 0
    sa = _jload(meta / "scope_audit.json")
    if isinstance(sa, dict):
        scope_rejected = int(sa.get("rejected") or sa.get("out_of_scope") or 0)

    report = {
        "schema": "bugbountyci.final_report.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target or (eh.get("target") if isinstance(eh, dict) else "") or "",
        "engine_health_overall": (eh.get("overall") if isinstance(eh, dict) else None),
        "run_state": _state[0],
        "run_state_sentence": _state[1],
        "quality_gate": qg.get("verdict") if isinstance(qg, dict) else None,
        "metrics": {
            "total_candidates": overall.get("total_candidates"),
            "total_evidence": overall.get("total_evidence"),
            "raw_signal_count": overall.get("raw_signal_count"),
            "effective_signal_count_after_clustering": overall.get(
                "effective_signal_count_after_clustering"
            ),
            "duplicate_clusters": len(overall.get("likely_duplicate_clusters") or []),
            "classification_counts": overall.get("classification_counts"),
            "signal_precision": overall.get("signal_precision"),
        },
        "scope_rejected_hint": scope_rejected,
        "surfaces": {
            "GATE_0": (triage / "GATE_0.md").is_file(),
            "EASY_WINS": (triage / "EASY_WINS.md").is_file(),
            "EXPOSURE_SIGNATURES": (triage / "EXPOSURE_SIGNATURES.md").is_file(),
            "QUALITY_GATE": (triage / "QUALITY_GATE.md").is_file(),
            "hunter_queue": (det / "hunter_queue.md").is_file(),
            "pipeline_health": (meta / "pipeline_health.md").is_file(),
        },
        "limitations": [
            "No auto-CONFIRMED vulnerabilities.",
            "HIGH_SIGNAL is not a confirmed finding.",
            "Prefer triage/EASY_WINS.md and EXPOSURE_SIGNATURES.md for human review.",
            "Open GATE_0 before hunting.",
        ],
    }
    return report


def render_md(report: dict, results_dir: str) -> str:
    rd = Path(results_dir)
    lines = [
        "# BugBountyCI — Run Final Report",
        "",
        f"- **Target:** `{report.get('target') or '?'}`",
        f"- **Generated:** `{report.get('generated_at')}`",
        f"- **engine_health.overall:** `{report.get('engine_health_overall')}`",
        f"- **run_state:** `{report.get('run_state')}` - {report.get('run_state_sentence')}",
        f"- **Quality gate:** `{report.get('quality_gate')}`",
        "",
        "## Metrics (detection)",
        "",
    ]
    m = report.get("metrics") or {}
    for k, v in m.items():
        lines.append(f"- **{k}:** `{v}`")
    lines += ["", "## Operator surfaces present", ""]
    for k, v in (report.get("surfaces") or {}).items():
        lines.append(f"- {'✅' if v else '❌'} `{k}`")
    lines += ["", "## Limitations", ""]
    for lim in report.get("limitations") or []:
        lines.append(f"- {lim}")
    lines += ["", "## Next steps", ""]
    lines += [
        "1. Open `triage/GATE_0.md`",
        "2. Open `triage/EASY_WINS.md` / `triage/EXPOSURE_SIGNATURES.md` if present",
        "3. Review `detection/hunter_queue.md` (ranked leads — not confirmations)",
        "4. Trust post-export health on the Actions summary over any earlier HEALTHY line",
        "",
    ]
    # Embed short GATE_0 head if present
    gate = _read(rd / "triage" / "GATE_0.md", 4000)
    if gate:
        lines += ["## GATE_0 (excerpt)", "", "```", gate[:3500], "```", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()
    rd = Path(args.results_dir)
    triage = rd / "triage"
    triage.mkdir(parents=True, exist_ok=True)
    report = build(args.results_dir, args.target)
    (triage / "final_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (triage / "final_report.md").write_text(render_md(report, args.results_dir), encoding="utf-8")
    print(f"[final_report] wrote triage/final_report.md + .json under {rd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

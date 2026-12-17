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


def _step_id(message: str) -> str:
    """The step id out of a gate message like 'step s_scope outcome=failure - ...'."""
    parts = str(message or "").split()
    return parts[1] if len(parts) > 1 else ""


def run_state(phase_health: dict, phase_failures: list, engine_health_overall, outcome: dict | None = None) -> tuple:
    """The one word for this run, and the sentence that goes with it.

    The phase failure gate's own verdict comes first when it exists. Run 50055378509 was refused at its scope step
    ("Target is not a valid domain name: 'ifood'"), 76 of its 98 steps were skipped, and its artifact still said
    `run_state: COMPLETED_WITH_COLLECTION_GAPS - the scan completed and the collection was incomplete`. Nothing about
    that run completed a scan, and a lane reading the headline would take it for a target with gaps in collection.
    A run that stopped is `FAILED` or `CANCELLED`, says where it stopped, and says that nothing in the artifact
    measures the target.

    Until 2026-12-15 a run carried three different words for one state: the workflow conclusion `failure` (a phase gate
    tripped by a timed-out passive tool), `meta/pipeline_health.md` "Overall: BROKEN", and `engine_health: BROKEN` in
    the final report. None of them said the true thing - the scan completed, the collection was incomplete - so a
    reader had to hold three records and reconcile them.
    """
    if isinstance(outcome, dict):
        verdict = str(outcome.get("verdict") or "").strip().lower()
        never = outcome.get("never_reached") or []
        where = f" at `{_step_id(never[0])}`" if never else ""
        if verdict == "cancelled":
            return ("CANCELLED",
                    f"the run was cancelled{where}: {len(never)} stage(s) never ran and nothing here measures the "
                    f"target. A zero in this artifact is the stop, not the target.")
        if verdict == "failure":
            observed = [x for x in (outcome.get("observed_failures") or []) if str(x).strip()]
            first = f" - {observed[0]}" if observed else ""
            return ("FAILED",
                    f"the run stopped{where}{first}. {len(never)} stage(s) never ran, so nothing in this artifact "
                    f"measures the target: read a zero here as a run that did not get that far, not as an empty "
                    f"target.")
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
    outcome = _jload(meta / "run_outcome.json")
    _state = run_state(phase_health, phase_failures, eh.get("overall") if isinstance(eh, dict) else None,
                       outcome if isinstance(outcome, dict) else None)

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
        "verdict": (outcome or {}).get("verdict") if isinstance(outcome, dict) else None,
        "stopped_at": _step_id((outcome or {}).get("never_reached", [""])[0]) if isinstance(outcome, dict) else "",
        "never_reached": len((outcome or {}).get("never_reached") or []) if isinstance(outcome, dict) else 0,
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
    ]
    if report.get("verdict"):
        lines.append(f"- **verdict (phase failure gate):** `{report.get('verdict')}`"
                     + (f" - stopped at `{report.get('stopped_at')}`, {report.get('never_reached')} stage(s) never ran"
                        if report.get("stopped_at") else ""))
    lines += [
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
    if report.get("run_state") in ("FAILED", "CANCELLED"):
        lines += [
            "1. Fix the stage that stopped the run and re-dispatch: nothing in this artifact is a lead, and none of "
            "the surfaces below carries a measurement of the target.",
            "2. Do not read an empty surface as an empty target - the run did not reach it.",
            "",
        ]
        gate = _read(rd / "triage" / "GATE_0.md", 4000)
        if gate:
            lines += ["## GATE_0 (excerpt)", "", "```", gate[:3500], "```", ""]
        return "\n".join(lines)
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

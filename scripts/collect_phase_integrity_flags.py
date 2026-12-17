#!/usr/bin/env python3
"""Collect critical-phase ERROR/PARTIAL flags for pipeline health.

Used by the Pipeline Health Report step so pipeline_health.md reflects
smart_fuzzing/access_control/ssrf/... failures — not only arjun/nuclei.
write_pipeline_exports.py also derives these independently; this keeps
the MD producer honest so #37 is not the only defense.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_outcome  # noqa: E402 - the shared four-state vocabulary (run_outcome.NEVER_RAN and friends)

# A phase file that never appears is a finding of its own, but only when the run
# was supposed to reach that stage. Until 2026-12-13 the loop below skipped a
# missing file silently, which is how a step that exited 1 (Information
# Disclosure, aiven.io run) left no trace in pipeline health. Flagging every
# absent name unconditionally over-corrects: a run that aborts early genuinely
# never reaches the later stages, and twelve "did not report" lines bury the one
# that failed. So absence is judged only for a tree that looks like a pipeline
# run at all, measured as at least half of CRITICAL_PHASES having written a file
# (the aiven run had 12 of 13). A tree below that line is a partial run or a
# fixture, and its absent names are not evidence about any stage.
CRITICAL_PHASES = (
    # phases every run writes, added 2026-12-13: a gate that watched only nine
    # names could not see a stage whose status file never landed.
    "dns_resolve",
    "gate_live",
    "gate_urls",
    "github_recon",
    "smart_fuzzing",
    "information_disclosure",
    "ssrf",
    "open_redirect",
    "access_control",
    "port_scan",
    "live_probe",
    "url_collection",
    "arjun",
)


def collect_phase_integrity_flags(results_dir: str, run_cancelled: bool = False) -> list[str]:
    flags: list[str] = []
    phases = Path(results_dir) / "meta" / "phases"
    if not phases.is_dir():
        return flags
    present = sum(1 for name in CRITICAL_PHASES if (phases / f"{name}.json").is_file())
    judge_absence = present * 2 >= len(CRITICAL_PHASES)
    for name in CRITICAL_PHASES:
        pj = phases / f"{name}.json"
        if not pj.is_file():
            if not judge_absence:
                continue
            if run_cancelled:
                # Three states, three words: ran and passed, ran and failed, never ran because the run
                # stopped. A cancelled run never reaches the later stages, so their absence is a fact
                # about the cancellation and not about the stage - and it is neither a pass nor a
                # failure. Before this, every cancelled run reported the stages it never reached as
                # critical failures (run 50019432970: access_control, open_redirect and ssrf "absent"
                # because the cancel landed at step 50).
                flags.append(
                    f"\u2139\ufe0f **{name} phase={run_outcome.NEVER_RAN}** \u2014 the run was cancelled before this "
                    f"stage, so it neither passed nor failed and must not be counted as either."
                )
                continue
            flags.append(
                f"\u26a0\ufe0f **{name} phase file absent** \u2014 this stage did not report, so do not "
                f"read the stage as EMPTY_VALID. A missing file means the step either never "
                f"ran or died before it could write one; check the step log for that name."
            )
            continue
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError, ValueError):
            flags.append(
                f"⚠️ **{name} phase file malformed** — do not treat as clean empty."
            )
            continue
        if not isinstance(data, dict):
            flags.append(
                f"⚠️ **{name} phase file unexpected type** — do not treat as clean empty."
            )
            continue
        st = str(data.get("status") or "")
        stu = st.upper()
        stl = st.lower()
        if stl == "not_applicable":
            precondition = str(data.get("precondition") or "").strip()
            if not precondition:
                flags.append(
                    f"\u26a0\ufe0f **{name} phase=not_applicable with no precondition** \u2014 a stage may "
                    f"only be declared out of scope when it names the precondition that is absent, "
                    f"otherwise the word is a quiet pass."
                )
            else:
                flags.append(
                    f"\u2139\ufe0f **{name} phase=not_applicable** \u2014 precondition absent: {precondition}. "
                    f"This stage was out of scope for this run and measured nothing; it is not a pass and "
                    f"it is not a failure."
                )
            continue
        if stl == "blocked_by_environment":
            precondition = str(data.get("precondition") or "").strip() or "an environment precondition"
            detail = data.get("detail") or ""
            flags.append(
                f"\u26a0\ufe0f **{name} phase=blocked_by_environment** \u2014 {precondition}. {detail}. "
                f"This is an environment fact, not a target fact: the stage could not run because a "
                f"precondition was absent, and it is fixed in settings, not in the target."
            )
            continue
        if stl == "not_configured":
            detail = data.get("detail") or ""
            flags.append(
                f"\u2139\ufe0f **{name} phase=not_configured** \u2014 {detail}. This stage was never "
                f"invoked, which is not the same fact as a stage that ran and found nothing."
            )
            continue
        if stu in ("ERROR", "PARTIAL") or st.lower() in ("error", "partial"):
            detail = data.get("detail") or ""
            flags.append(
                f"⚠️ **{name} phase={st}** — {detail}. "
                f"Do not treat this stage as EMPTY_VALID or complete."
            )
    for pj in sorted(phases.glob("*.json")):
        name = pj.stem
        if name in CRITICAL_PHASES:
            continue
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError, ValueError):
            flags.append(
                f"⚠️ **{name} phase file malformed** — do not treat as clean empty."
            )
            continue
        if not isinstance(data, dict):
            flags.append(
                f"⚠️ **{name} phase file unexpected type** — do not treat as clean empty."
            )
            continue
        if str(data.get("status") or "").lower() == "not_applicable":
            precondition = str(data.get("precondition") or "").strip()
            if not precondition:
                flags.append(
                    f"⚠️ **{name} phase=not_applicable with no precondition** — a stage may only be "
                    f"declared out of scope when it names the precondition that is absent."
                )
            else:
                flags.append(
                    f"ℹ️ **{name} phase=not_applicable** — precondition absent: {precondition}. Out of "
                    f"scope for this run; it measured nothing, which is neither a pass nor a failure."
                )
            continue
        if str(data.get("status") or "").lower() == "blocked_by_environment":
            precondition = str(data.get("precondition") or "").strip() or "an environment precondition"
            flags.append(
                f"\u26a0\ufe0f **{name} phase=blocked_by_environment** \u2014 {precondition}. "
                f"{data.get('detail', '')}. This is an environment fact, not a target fact: the stage "
                f"could not run because a precondition was absent, and it is fixed in settings."
            )
            continue
        if str(data.get("status") or "").lower() == "not_configured":
            flags.append(
                f"ℹ️ **{name} phase=not_configured** — {data.get('detail', '')}. This stage was "
                f"never invoked, which is not the same fact as a stage that ran and found nothing."
            )
    return flags


def run_cancelled_from_steps(path: str) -> bool:
    """Whether the steps context says the run was cancelled.

    The health report reads these flags from this CLI, not from phase_gate, so the cancellation
    has to be readable here too - otherwise the informational half of the never_ran state exists
    only inside the gate and the report still calls a cancelled stage absent.
    """
    try:
        steps = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return any(str((v or {}).get("conclusion") or (v or {}).get("outcome") or "").lower() == "cancelled"
               for v in (steps or {}).values() if isinstance(v, dict))


def main() -> int:
    args = [a for a in sys.argv[1:]]
    steps = ""
    if "--steps" in args:
        i = args.index("--steps")
        steps = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
    rd = args[0] if args else ""
    if not rd:
        print("usage: collect_phase_integrity_flags.py <results_dir> [--steps steps.json]", file=sys.stderr)
        return 2
    for f in collect_phase_integrity_flags(rd, run_cancelled=run_cancelled_from_steps(steps) if steps else False):
        print(f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

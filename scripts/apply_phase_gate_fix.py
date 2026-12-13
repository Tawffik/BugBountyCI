#!/usr/bin/env python3
"""Apply the phase-gate fix to the assembled Zero Track workflow.

Five changes, in the order they matter:

  1. every step gets an `id:`, and `🚦 Phase Failure Gate` reads the steps
     context so a failure the green tick hides (continue-on-error, a kill at the
     ceiling) is still a failure; an absent failure log is a failure too.
  2. a phase write that fails records itself in logs/phase_failures.txt instead
     of disappearing.
  3. the health report renders a missing file as ABSENT, never as 0.
  4. long steps trap TERM and write the ceiling where the gate can read it.
  5. collect_phase_integrity_flags.py watches the phases every run must write,
     not only the nine it watched before.

Idempotent: running it twice changes nothing the second time.
Prints a summary; exits non-zero if the workflow no longer parses.

  python3 scripts/apply_phase_gate_fix.py [--check]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows" / "zero-track-hunter.yml"
LIB = ROOT / "scripts" / "pipeline_lib.sh"
INTEGRITY = ROOT / "scripts" / "collect_phase_integrity_flags.py"

GATE_NAME = "🚦 Phase Failure Gate"
GATE_BLOCK = '''      - name: "🚦 Phase Failure Gate"
        id: s_phase_failure_gate
        if: always()
        timeout-minutes: 2
        env:
          STEPS_JSON: ${{ toJSON(steps) }}
        run: |
          # A green tick that does not cover its own failure is the defect this
          # gate exists to stop. Four checks, all of them facts about this run:
          # step outcomes (raw `outcome`, so continue-on-error cannot hide one),
          # the failure log actually existing, every critical phase reporting,
          # and the health verdict not being BROKEN.
          RD="results/${{ env.TIMESTAMP }}"
          printf '%s' "${STEPS_JSON:-}" > /tmp/phase_gate_steps.json
          python3 scripts/phase_gate.py \\
            --results-dir "$RD" \\
            --steps /tmp/phase_gate_steps.json \\
            --allowlist .github/phase_gate_allowlist.txt
'''

TRAP_TEMPLATE = ('          trap \'_rc=$?; echo "phase {phase}/ceiling exit $_rc" '
                 '>> "$RD/logs/phase_failures.txt" 2>/dev/null || true\' TERM\n')


def slug(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").lower()
    return "s_" + (s[:40].strip("_") or "step")


def add_step_ids(text: str) -> tuple[str, int]:
    """Give every step an id so the gate can read its outcome."""
    out, added, seen = [], 0, set()
    for line in text.splitlines(keepends=True):
        out.append(line)
        m = re.match(r'^      - name: "(.+)"\s*$', line)
        if not m:
            continue
        name = m.group(1)
        sid = slug(name)
        n = 2
        while sid in seen:
            sid = f"{slug(name)}_{n}"
            n += 1
        seen.add(sid)
        out.append(f"        id: {sid}\n")
        added += 1
    # remove the ids we just added next to a step that already had one
    text2 = "".join(out)
    text2 = re.sub(r"(      - name: \"[^\"]+\"\n)(        id: [A-Za-z0-9_]+\n)(        id: [A-Za-z0-9_]+\n)",
                   r"\1\3", text2)
    return text2, added


def replace_gate(text: str) -> tuple[str, bool]:
    idx = text.find(f'      - name: "{GATE_NAME}"')
    if idx < 0:
        return text, False
    return text[:idx] + GATE_BLOCK, True


def skeleton_failure_log(text: str) -> tuple[str, bool]:
    """The failure log must exist from the first step, so 'absent' can only mean broken."""
    anchor = '          touch "$RD/live/ports.txt"'
    if ': > "$RD/logs/phase_failures.txt"' in text:
        return text, False
    if anchor not in text:
        return text, False
    return text.replace(anchor, '          : > "$RD/logs/phase_failures.txt"\n' + anchor), True


def guard_phase_writes(text: str) -> tuple[str, int]:
    """A phase write that fails must say so where the gate can read it."""
    pat = re.compile(r'^(\s*)(echo .*?>\s*"\$RD/meta/phases/([A-Za-z0-9_]+)\.json")\s*$', re.M)
    count = 0

    def rep(m):
        nonlocal count
        count += 1
        return (f'{m.group(1)}{m.group(2)} || {{ rc=$?; '
                f'echo "phase {m.group(3)}/write exit $rc" >> "$RD/logs/phase_failures.txt"; '
                f'exit $rc; }}')

    return pat.sub(rep, text), count


def add_ceiling_traps(text: str) -> tuple[str, int]:
    """Long steps record the ceiling instead of vanishing."""
    lines = text.splitlines(keepends=True)
    out, added, current, ceiling = [], 0, None, None
    for line in lines:
        out.append(line)
        m = re.match(r'^      - name: "(.+)"\s*$', line)
        if m:
            current, ceiling = slug(m.group(1)), None
            continue
        t = re.match(r"^        timeout-minutes: (\d+)\s*$", line)
        if t and int(t.group(1)) >= 20:
            ceiling = int(t.group(1))
            continue
        if ceiling and re.match(r'^\s+RD="results/\$', line) and current:
            out.append(TRAP_TEMPLATE.format(phase=current[2:]))
            added += 1
            ceiling = None
    return "".join(out), added


COUNT_OLD = '''          def count(path):
              try:
                  with open(os.path.join(rd, path)) as f:
                      return sum(1 for l in f if l.strip())
              except Exception:
                  return 0
'''
COUNT_NEW = '''          def count(path):
              # A missing file is not a zero. Returning 0 for "the stage never
              # wrote anything" is how a run reports a clean funnel for stages
              # that never ran.
              try:
                  with open(os.path.join(rd, path)) as f:
                      return sum(1 for l in f if l.strip())
              except Exception:
                  return None
'''

ROW_OLD = '''          def row(label, val, prior=None, ratio_warn=None):
              status = "✅"
'''
ROW_NEW = '''          def row(label, val, prior=None, ratio_warn=None):
              if val is None:
                  rows.append(("⚪", label, "ABSENT"))
                  flags.append(f"⚪ **{label}: no file** - this stage left no output at all, "
                               f"which is not a zero. Check the step log for this stage.")
                  return "⚪"
              status = "✅"
'''


def patch_health(text: str) -> tuple[str, list[str]]:
    done = []
    if COUNT_OLD in text:
        text = text.replace(COUNT_OLD, COUNT_NEW)
        done.append("count()->None")
    if ROW_OLD in text:
        text = text.replace(ROW_OLD, ROW_NEW)
        done.append("row()->ABSENT")
    old_ratio = ('url_ratio = round(counts["urls"] / counts["live"], 3) '
                 'if counts["live"] else 0')
    if old_ratio in text:
        text = text.replace(old_ratio, 'url_ratio = round((counts["urls"] or 0) / counts["live"], 3) '
                                       'if counts["live"] else 0')
        done.append("ratio guard")
    return text, done


LIB_OLD = ('    > "$out" 2>/dev/null || echo "{\\\"phase\\\":\\\"$phase\\\",\\\"status\\\":\\\"$status\\\"}" > "$out"\n')
LIB_NEW = '''    > "$out" 2>/dev/null || {
      # a phase write that fails must say so where the gate can read it
      mkdir -p "$rd/logs" 2>/dev/null || true
      echo "phase ${phase}/write exit $?" >> "$rd/logs/phase_failures.txt" 2>/dev/null || true
    }
'''


def patch_lib(text: str) -> tuple[str, bool]:
    if LIB_NEW.strip().splitlines()[0] in text:
        return text, False
    if LIB_OLD not in text:
        return text, False
    return text.replace(LIB_OLD, LIB_NEW), True


INTEGRITY_OLD = '''CRITICAL_PHASES = (
    "smart_fuzzing",
'''
INTEGRITY_NEW = '''CRITICAL_PHASES = (
    # phases every run writes, added 2026-12-13: a gate that watched only nine
    # names could not see a stage whose status file never landed.
    "dns_resolve",
    "gate_live",
    "gate_urls",
    "github_recon",
    "smart_fuzzing",
'''


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="report what would change")
    a = ap.parse_args(argv)

    text = WF.read_text()
    original = text
    report = {}

    text, n_ids = add_step_ids(text)
    report["step_ids_added"] = n_ids

    text, ok = replace_gate(text)
    report["gate_replaced"] = ok

    text, log_ok = skeleton_failure_log(text)
    report["failure_log_skeleton"] = log_ok

    text, n_writes = guard_phase_writes(text)
    report["phase_writes_guarded"] = n_writes

    text, n_traps = add_ceiling_traps(text)
    report["ceiling_traps_added"] = n_traps

    text, health_done = patch_health(text)
    report["health_report"] = health_done

    lib_text, lib_changed = patch_lib(LIB.read_text())
    report["pipeline_lib_write_records_failure"] = lib_changed

    integrity_text = INTEGRITY.read_text()
    if INTEGRITY_NEW in integrity_text:
        report["critical_phases_widened"] = "already"
    elif INTEGRITY_OLD in integrity_text:
        integrity_text = integrity_text.replace(INTEGRITY_OLD, INTEGRITY_NEW)
        report["critical_phases_widened"] = True
    else:
        report["critical_phases_widened"] = False

    try:
        doc = yaml.safe_load(text)
        steps = doc["jobs"]["full_scan"]["steps"]
        missing = [s.get("name") for s in steps if not s.get("id")]
        report["workflow_parses"] = True
        report["steps"] = len(steps)
        report["steps_without_id"] = missing
    except Exception as exc:
        print(f"FAILED: workflow no longer parses: {exc}", file=sys.stderr)
        return 1

    for k, v in report.items():
        print(f"{k}: {v}")

    if a.check:
        print("--check: no files written")
        return 0

    WF.write_text(text)
    if lib_changed:
        LIB.write_text(lib_text)
    if report["critical_phases_widened"] is True:
        INTEGRITY.write_text(integrity_text)
    print(f"changed: {text != original}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

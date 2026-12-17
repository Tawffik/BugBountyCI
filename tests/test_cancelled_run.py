#!/usr/bin/env python3
"""Three states, three words: passed, failed, never ran.

    python3 test_cancelled_run.py [repo-root]

A cancelled run must not report the stages it never reached as failures, and a completed run
must still report them. Both halves are asserted, because a fix that silences absence for
everyone would be worse than the defect.
"""
import json, os, subprocess, sys, tempfile, pathlib

PRESENT = ("dns_resolve","gate_live","gate_urls","github_recon","smart_fuzzing",
           "information_disclosure","port_scan","live_probe","url_collection","arjun")
NEVER_RAN = ("access_control","open_redirect","ssrf")

def build(tmp, steps):
    rd = tmp / "run"; (rd / "meta" / "phases").mkdir(parents=True); (rd / "logs").mkdir()
    for n in PRESENT:
        (rd / "meta" / "phases" / f"{n}.json").write_text(json.dumps({"phase": n, "status": "ok"}))
    (rd / "logs" / "phase_failures.txt").write_text("")
    (rd / "meta" / "pipeline_health.md").write_text("# health\n\n## Overall: OK\n")
    (rd / "steps.json").write_text(json.dumps(steps))
    return rd

def verdict(root, rd):
    gate = pathlib.Path(root, "scripts", "phase_gate.py")
    if not gate.exists():
        gate = pathlib.Path(root, "phase_gate.py")   # running against a bare pair of scripts
    r = subprocess.run([sys.executable, str(gate),
                        "--results-dir", str(rd), "--steps", str(rd / "steps.json")],
                       capture_output=True, text=True)
    return [l for l in r.stdout.splitlines() if l.startswith("::error::")]

def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    tmp = pathlib.Path(tempfile.mkdtemp())
    cancelled_steps = {"s_x": {"outcome": "cancelled", "conclusion": "cancelled"}}
    complete_steps = {"s_x": {"outcome": "success", "conclusion": "success"}}
    fails = []

    c = verdict(root, build(tmp / "c", cancelled_steps))
    for n in NEVER_RAN:
        if any(f"{n} phase file absent" in e for e in c):
            fails.append(f"a cancelled run still reports {n} as absent")
    if not any("was cancelled" in e for e in c):
        fails.append("the cancelled step itself must still be reported")

    d = verdict(root, build(tmp / "d", complete_steps))
    for n in NEVER_RAN:
        if not any(f"{n} phase file absent" in e for e in d):
            fails.append(f"a completed run must still report {n} as absent")

    print("cancelled run, %d reason(s)" % len(c))
    for e in c: print("   ", e[:150])
    print("completed run, %d reason(s)" % len(d))
    for e in d: print("   ", e[:150])
    for f in fails: print("FAIL:", f)
    print("PASS" if not fails else "FAILED")
    return 1 if fails else 0

if __name__ == "__main__":
    raise SystemExit(main())

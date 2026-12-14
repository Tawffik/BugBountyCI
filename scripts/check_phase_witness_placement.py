#!/usr/bin/env python3
"""Every phase requirement must be the last non-blank line of its run block.

A requirement placed before the command that writes the artefact can never pass, and
one placed inside an if/else or before a line continuation can be skipped entirely.
Both look identical to a correct witness in a diff, and both were shipped: six of the
first seventeen insertions were wrong, and three later ones required an artefact before
the builder that produced it. A reviewer cannot see this; a check can.

Exit 0 clean, 1 violations, 2 unreadable input.
"""
import sys

try:
    import yaml
except ImportError:
    print("error: pyyaml is required", file=sys.stderr)
    sys.exit(2)

DEFAULT = ".github/workflows/zero-track-hunter.yml"


def violations(path):
    with open(path, encoding="utf-8") as fh:
        wf = yaml.safe_load(fh)
    out = []
    for job_id, job in (wf.get("jobs") or {}).items():
        for i, step in enumerate(job.get("steps") or []):
            run = step.get("run")
            if not run:
                continue
            lines = [l for l in run.splitlines() if l.strip()]
            req = [k for k, l in enumerate(lines) if "phase_require" in l]
            name = step.get("name") or "step-%d" % i
            if not req:
                if any("phase_begin" in l for l in lines):
                    out.append((job_id, name, "has phase_begin but no phase_require"))
                continue
            if any("phase_" in l for l in lines) and not any("pipeline_lib.sh" in l for l in lines):
                out.append((job_id, name, "calls phase_* but never sources scripts/pipeline_lib.sh "
                                           "(phase_begin: command not found, exit 127, a worse step than before)"))
            if len(req) > 1:
                out.append((job_id, name, "%d phase_require lines; exactly one witness per step" % len(req)))
            after = lines[req[-1] + 1:]
            if after:
                out.append((job_id, name, "requirement is not the last non-blank line; %d line(s) follow, first: %s"
                            % (len(after), after[0].strip()[:70])))
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    bad = violations(path)
    for job, name, why in bad:
        print("FAIL %s / %s: %s" % (job, name, why))
    if bad:
        print("\n%d witness placement violation(s). A requirement must sit at the true end of the step body, "
              "after the command that writes the artefact." % len(bad))
        return 1
    print("clean: every phase requirement is the last non-blank line of its run block")
    return 0


if __name__ == "__main__":
    sys.exit(main())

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
            # An early exit after phase_begin and before the requirement is a path that
            # never reports: the sentinel stays, or worse, the step ends green with nothing
            # written. Python `return` inside a heredoc is not a shell exit, so heredoc
            # bodies are skipped.
            shell, heredoc = [], None
            for l in run.splitlines():
                st = l.strip()
                if heredoc:
                    if st == heredoc:
                        heredoc = None
                    continue
                m = __import__("re").match(r".*<<-?\s*'?\"?([A-Za-z_][A-Za-z0-9_]*)'?\"?\s*$", st)
                if m:
                    heredoc = m.group(1)
                    shell.append(st)
                    continue
                shell.append(st)
            begun = next((k for k, l in enumerate(shell) if "phase_begin" in l), None)
            if begun is not None and req:
                for k in range(begun + 1, len(shell) - 1):
                    context = " ".join(shell[max(0, k - 6):k])
                    exempt = any(t in context for t in ("require_tools", "require_any_tool", "write_phase_not_configured"))
                    near = " ".join(shell[max(0, k - 2):k])
                    reported = "phase_require" in near
                    if __import__("re").match(r"exit\b", shell[k]) and "phase_require" not in shell[k] and not exempt and not reported:
                        out.append((job_id, name, "exit at line %d of the run block is after phase_begin and before the "
                                                    "requirement: that path never states its result (%s)" % (k + 1, shell[k][:40])))
                        break
            if any("phase_" in l for l in lines) and not any("pipeline_lib.sh" in l for l in lines):
                out.append((job_id, name, "calls phase_* but never sources scripts/pipeline_lib.sh "
                                           "(phase_begin: command not found, exit 127, a worse step than before)"))
            # One requirement per path, not one per step: a path that exits needs its own.
            # Exactly one requirement must be the step's closing witness.
            closing = [k for k in req
                       if not (lines[k + 1:k + 3] and __import__("re").match(r"(exit|return)\b", lines[k + 1].strip()))]
            if len(closing) != 1:
                out.append((job_id, name, "%d requirement(s) close the step; exactly one must" % len(closing)))
            after = lines[req[-1] + 1:]
            # A requirement that ends a path (immediately followed by exit/return) is doing
            # its job: that path reports before it leaves. Only a requirement with real work
            # after it is a violation.
            if after and __import__("re").match(r"(exit|return)\b", after[0].strip()) and len(after) <= 2:
                after = []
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

#!/usr/bin/env python3
"""Run the regression suite so that a red run names itself.

The Actions log endpoint needs auth, so a failing run cannot be read back from
the API. Annotations and the step summary do not: this runs pytest, streams its
output, and on failure writes the failing test ids to both. A red run then says
which test failed without anyone opening the log.

  python3 scripts/ci_pytest_report.py [extra pytest args]

Exit code is pytest's, so the step still fails.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

MAX_ANNOTATIONS = 10
TAIL_LINES = 20
FAILED = re.compile(r"^FAILED (\S+)(?: - (.*))?$", re.M)


def parse_failures(text: str) -> list[tuple[str, str]]:
    """Failing test ids and the first line of each failure message."""
    out: list[tuple[str, str]] = []
    for match in FAILED.finditer(text):
        nodeid = match.group(1)
        message = (match.group(2) or "").strip()
        out.append((nodeid, message.splitlines()[0] if message else ""))
    return out


def escape(text: str) -> str:
    """Workflow command escaping, so a message cannot break the annotation."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv: list[str]) -> int:
    runner_temp = Path(os.environ.get("RUNNER_TEMP") or "/tmp")
    log = runner_temp / "pytest.log"
    cmd = [sys.executable, "-m", "pytest", "tests/", "-q", "--tb=short", *argv]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    text = proc.stdout + proc.stderr
    log.write_text(text)

    failures = parse_failures(text)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")

    if proc.returncode != 0 and not failures:
        line = (
            f"pytest exited {proc.returncode} without a FAILED line - the suite "
            f"did not run to completion; see the step log"
        )
        print(f"::error::{escape(line)}")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(f"### {line}\n\n")
        return proc.returncode

    if failures:
        print(f"::error::{len(failures)} test(s) failed:")
        for nodeid, message in failures[:MAX_ANNOTATIONS]:
            path = nodeid.split("::")[0]
            print(
                f"::error file={path},title=pytest failure::"
                f"{escape(nodeid + (' - ' + message if message else ''))}"
            )
        if len(failures) > MAX_ANNOTATIONS:
            print(
                f"::error::and {len(failures) - MAX_ANNOTATIONS} more failing tests "
                f"- listed in the step summary"
            )
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(f"### {len(failures)} failing test(s)\n\n")
                for nodeid, message in failures:
                    fh.write(f"- `{nodeid}`" + (f" - {message}" if message else "") + "\n")
                fh.write(f"\nLast {TAIL_LINES} lines:\n\n```\n")
                fh.write("\n".join(text.splitlines()[-TAIL_LINES:]))
                fh.write("\n```\n")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

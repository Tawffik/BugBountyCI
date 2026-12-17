#!/usr/bin/env python3
"""The late-fed scanners' record: four states per tool, and the reason for each.

Extracted from the inline python that used to sit at the end of scripts/run_late_fed_scanners.sh
(2026-12-17) because it could not be tested where it lived: it was a python program inside a bash
double-quoted string, so one pair of quotes in a comment was a syntax error, and the three states
that matter were decided by a comprehension nobody could read.

What it decides, per tool:
  not_run   - the feed was empty, the guard refused it, or the tool is not installed
  error     - the tool exited non-zero, or it exited zero in milliseconds over a non-empty feed
  refused   - the tool's own output says it tested nothing ("No valid URLs to test.")
  empty     - the tool exited zero, said nothing of the kind, and wrote no findings
  findings  - it wrote findings

Run 49923903214 is why each of the first three exists: dalfox panicked, corsy refused the feed, and
crlfuzz exited 0 after 55 ms over 40 URLs - and all three were recorded "empty - a real result over
a non-empty input", which is a claim about the target that the run never made.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

FLOOR_MS = 1000
REFUSAL = ("no valid url", "nothing to test", "no urls to test", "no targets", "no input")

TOOLS = {
    "dalfox": {"output": "targeted/dalfox_xss.txt", "feed": "feed/dalfox_urls.txt", "rc": "DF_RC", "ms": "DF_MS", "said": "DF_SAID"},
    "corsy": {"output": "targeted/corsy_findings.txt", "feed": "feed/corsy_urls.txt", "rc": "CY_RC", "ms": "CY_MS", "said": "CY_SAID"},
    "crlfuzz": {"output": "targeted/crlfuzz_findings.txt", "feed": "feed/crlf_urls.txt", "rc": "CF_RC", "ms": "CF_MS", "said": "CF_SAID"},
}


def count_lines(path: Path) -> int | None:
    if not path.is_file():
        return None
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def classify(rc, said, findings, feed, ms, not_run=False):
    """(state, why). `why` is a sentence when the state needs one."""
    if not_run:
        return "not_run", ""
    try:
        rc = int(rc or 0)
        ms = int(ms or 0)
    except (TypeError, ValueError):
        rc, ms = 0, 0
    if rc != 0:
        return "error", "the tool exited %d" % rc
    low = (said or "").lower()
    for phrase in REFUSAL:
        if phrase in low:
            return "refused", "the tool said it tested nothing: %r" % _sentence(said, phrase)
    if not findings and feed and ms < FLOOR_MS:
        return "error", ("exited 0 in %d ms over %d feed URLs and wrote nothing: it attempted nothing"
                         % (ms, feed))
    if findings:
        return "findings", ""
    return "empty", ""


def _sentence(said: str, phrase: str) -> str:
    for line in (said or "").splitlines():
        if phrase in line.lower():
            return line.strip()
    return phrase


def build(rd: Path, env: dict) -> dict:
    not_run = set((env.get("LATE_NOT_RUN") or "").split())
    states, why, detail = {}, {}, {}
    for tool, spec in TOOLS.items():
        findings = count_lines(rd / spec["output"])
        feed = count_lines(rd / spec["feed"])
        state, reason = classify(env.get(spec["rc"]), env.get(spec["said"]), findings, feed,
                                 env.get(spec["ms"]), not_run=tool in not_run)
        states[tool] = state
        if reason:
            why[tool] = reason
        detail[tool] = findings
    arjun = count_lines(rd / "targeted/arjun_params.txt")
    detail["arjun_params"] = arjun
    detail["not_run"] = sorted(not_run)
    return {
        "phase": "late_fed_scanners",
        "states": states,
        "states_why": why,
        "tool_said": {t: (env.get(TOOLS[t]["said"]) or "").strip().splitlines()[-1:] or [""] for t in TOOLS},
        "status": "not_run" if not_run else "ok",
        "detail": detail,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    summary = build(rd, dict(os.environ))
    (rd / "meta" / "phases").mkdir(parents=True, exist_ok=True)
    (rd / "meta" / "phases" / "late_fed_scanners.json").write_text(json.dumps(summary) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

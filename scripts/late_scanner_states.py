#!/usr/bin/env python3
"""The late-fed scanners' record: five states per tool, and the reason for each.

Extracted from the inline python that used to sit at the end of scripts/run_late_fed_scanners.sh
(2026-12-17) because it could not be tested where it lived: it was a python program inside a bash
double-quoted string, so one pair of quotes in a comment was a syntax error, and the three states
that matter were decided by a comprehension nobody could read.

What it decides, per tool:
  not_run    - the feed was empty, the guard refused it, or the tool is not installed
  cut_short  - the tool was stopped at its wall-clock budget, having covered part of the feed. The
               sentence carries both numbers: "cut short at 12.0 minutes over 240 of 4000 feed URLs"
  error      - the tool exited non-zero, or it exited zero in milliseconds over a non-empty feed
  refused    - the tool's own output says it tested nothing ("No valid URLs to test.")
  empty      - the tool exited zero, said nothing of the kind, and wrote no findings
  findings   - it wrote findings

Run 49923903214 is why each of the first three exists: dalfox panicked, corsy refused the feed, and
crlfuzz exited 0 after 55 ms over 40 URLs - and all three were recorded "empty - a real result over a
non-empty input", which is a claim about the target that the run never made.

cut_short is the fifth, added 2026-12-17 for run 50057082301, where dalfox ran 28 minutes with nothing
bounding it inside the stage and the only possible end was a kill at the step's 40-minute ceiling. A
killed tool exits 124, which the old vocabulary read as `error` - a tool that broke. It did not break;
it ran out of the time the run gave it, and the difference matters to whoever reads the report.

The one line this writes (meta/phases/late_fed_scanners.line) is what the step states in its phase
statement. The statement used to be `dalfox=present corsy=present crlfuzz=present`, which is a fact
about the toolchain and not about the target: presence is not coverage.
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
    "dalfox": {"output": "targeted/dalfox_xss.txt", "feed": "feed/dalfox_urls.txt", "rc": "DF_RC",
               "ms": "DF_MS", "said": "DF_SAID", "cut": "meta/cut/dalfox.json"},
    "corsy": {"output": "targeted/corsy_findings.txt", "feed": "feed/corsy_urls.txt", "rc": "CY_RC",
              "ms": "CY_MS", "said": "CY_SAID", "cut": "meta/cut/corsy.json"},
    "crlfuzz": {"output": "targeted/crlfuzz_findings.txt", "feed": "feed/crlf_urls.txt", "rc": "CF_RC",
                "ms": "CF_MS", "said": "CF_SAID", "cut": "meta/cut/crlfuzz.json"},
}


def count_lines(path: Path) -> int | None:
    if not path.is_file():
        return None
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def read_cut(rd: Path, rel: str) -> dict:
    """The chunked runner's own record for this tool, when it wrote one and the tool was stopped."""
    p = rd / rel
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("state") != "cut_short":
        return {}
    return data


def classify(rc, said, findings, feed, ms, not_run=False, cut=""):
    """(state, why). `why` is a sentence when the state needs one."""
    if not_run:
        # A tool that was never invoked was not stopped at a budget either: not_run wins.
        return "not_run", ""
    if cut:
        # Before the exit code is read: a killed tool exits 124, and 124 is not a tool that broke.
        return "cut_short", cut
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
    states, why, detail, cut_short = {}, {}, {}, {}
    cut_records = {}
    for tool, spec in TOOLS.items():
        findings = count_lines(rd / spec["output"])
        feed = count_lines(rd / spec["feed"])
        record = read_cut(rd, spec.get("cut") or "")
        cut_message = str(record.get("message") or "") if record else ""
        state, reason = classify(env.get(spec["rc"]), env.get(spec["said"]), findings, feed,
                                 env.get(spec["ms"]), not_run=tool in not_run, cut=cut_message)
        states[tool] = state
        if reason:
            why[tool] = reason
        if state == "cut_short":
            cut_short[tool] = cut_message
            cut_records[tool] = record
        detail[tool] = findings
    arjun = count_lines(rd / "targeted/arjun_params.txt")
    detail["arjun_params"] = arjun
    detail["not_run"] = sorted(not_run)
    return {
        "phase": "late_fed_scanners",
        "states": states,
        "states_why": why,
        "cut_short": cut_short,
        "tool_said": {t: (env.get(TOOLS[t]["said"]) or "").strip().splitlines()[-1:] or [""] for t in TOOLS},
        "status": "not_run" if not_run else "ok",
        "detail": detail,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "_cut_records": cut_records,
    }


def one_line(summary: dict) -> str:
    """The sentence the step states. States and, for a cut, the fraction of the feed it covered."""
    parts = []
    records = summary.get("_cut_records") or {}
    for tool in TOOLS:
        state = (summary.get("states") or {}).get(tool, "")
        findings = (summary.get("detail") or {}).get(tool)
        if state == "cut_short":
            rec = records.get(tool) or {}
            parts.append("%s=cut_short(%.1fm, %s/%s URLs)" % (
                tool, float(rec.get("minutes") or 0.0), rec.get("urls_done"), rec.get("urls_total")))
        elif state == "findings":
            parts.append("%s=findings(%s)" % (tool, findings if findings is not None else 0))
        else:
            parts.append("%s=%s" % (tool, state or "unknown"))
    return " ".join(parts)


def write(rd: Path, summary: dict) -> Path:
    out = rd / "meta" / "phases" / "late_fed_scanners.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    public = {k: v for k, v in summary.items() if not k.startswith("_")}
    out.write_text(json.dumps(public) + "\n", encoding="utf-8")
    (out.parent / "late_fed_scanners.line").write_text(one_line(summary) + "\n", encoding="utf-8")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    summary = build(rd, dict(os.environ))
    write(rd, summary)
    print(json.dumps({k: v for k, v in summary.items() if not k.startswith("_")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

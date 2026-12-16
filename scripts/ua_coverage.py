#!/usr/bin/env python3
"""Does every request this workflow makes carry the programme's user agent?

A programme's terms name a literal user agent (`required_headers` in the authority), and a run that goes out without it
breaks that programme's testing rules. A wasted run costs a night; a ban is permanent. So this check exists to be run at
the start of every run, before the first request, and its answer goes in the log where the run's own record keeps it.

It answers three questions, each of which has been the answer "no" at some point:

  1. Is there a hardcoded user agent left in the workflow? Until 2026-12-16 there was one - a browser string in the
     top-level `env` - and every tool that did not override it sent that instead of the programme's.
  2. Is the user agent resolved from the programme's terms, printed, and exported? The step is
     `s_programme_user_agent`; a run without it has nothing to put on a request.
  3. Does every step that invokes a target-facing tool source `scripts/pipeline_lib.sh`, which is where the tools are
     wrapped so the resolved value is attached? A step that does not source it sends whatever the tool defaults to.

Tools that cannot carry a UA are named rather than hidden, so the gap is a line in the run's record instead of a
surprise in a programme's inbox.

Usage:
  python3 scripts/ua_coverage.py --workflow .github/workflows/zero-track-hunter.yml
  python3 scripts/ua_coverage.py --workflow ... --report out.json --enforce
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Tools whose requests reach a target and which pipeline_lib.sh wraps.
WRAPPED = ("httpx", "katana", "ffuf", "crlfuzz", "nuclei", "gospider", "dalfox", "nikto", "wpscan", "hakrawler")
# Tools that reach a target and cannot carry the UA, with the reason. Named, never silent.
UNWRAPPED = {
    "subzy": "no user-agent option in its --help, so it is skipped and recorded not_configured",
    "arjun": "header support exists but its flag shape is unverified; a wrong flag fails the stage",
}
LIB = "scripts/pipeline_lib.sh"
# The resolution lives inside an existing pre-flight step rather than a step of its own: the step count is pinned by
# tests/test_workflows.py and the fault transcripts pin step numbers, so a new step is a change to the whole estate's
# bookkeeping. What matters is that the resolution happens before any request, which is checked by position below.
RESOLVE_MARKERS = ("--user-agent", "SCAN_USER_AGENT", "UA_SENT")
# A hardcoded browser UA is the defect. A self-identifying one is fine: third-party calls (enrichment, an LLM gateway)
# are not the target, and the programme's UA names which programme is being worked, so those calls identify the estate
# instead of pretending to be a browser.
HARDCODED_UA = re.compile(r"Mozilla/\d\.\d")


_PREFIX = re.compile(r"^(?:(?:proxychains4|bb_timeout|timeout|sudo|env|command)\s+(?:-\S+\s+|\d+\s+)*)")


def _invokes(text: str, tool: str) -> bool:
    """True when the shell text runs the tool, reading command position rather than any mention.

    `for tool in subfinder httpx katana ...; do ... --version` is a toolchain check, not a request to the target, and
    `command -v httpx` is a lookup. Both name the tool without running it, so a substring search over the step would
    report the toolchain step as an uncovered request site and the check would be noise nobody reads.
    """
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^(echo|printf|phase_statement|phase_require_statement|stage_result|write_phase_status)\b",
                    stripped):
            continue
        for segment in re.split(r"\|\||&&|;|\|", stripped):
            seg = _PREFIX.sub("", segment.strip())
            words = seg.split()
            if words and words[0] == tool:
                return True
    return False


def audit(workflow: Path, lib: Path) -> dict:
    raw = workflow.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml  # noqa: PLC0415 - optional, the text checks below still work without it

        doc = yaml.safe_load(raw)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "problems": [f"the workflow does not parse: {type(exc).__name__}: {exc}"],
                "wrapped": [], "unwrapped": UNWRAPPED, "steps_without_lib": []}

    problems: list[str] = []
    hardcoded = [n for n, line in enumerate(raw.splitlines(), 1) if HARDCODED_UA.search(line)
                 and not line.strip().startswith("#")]
    if hardcoded:
        problems.append(f"a hardcoded browser user agent is still in the workflow at line(s) {hardcoded[:5]}")

    steps = []
    for job in (doc.get("jobs") or {}).values():
        steps.extend(job.get("steps") or [])
    resolve_index = None
    for index, step in enumerate(steps):
        body = str(step.get("run") or "")
        if all(marker in body for marker in RESOLVE_MARKERS):
            resolve_index = index
            break
    if resolve_index is None:
        problems.append("no step resolves the programme's user agent from its terms, exports it and prints what it "
                        "will send (needs " + ", ".join(repr(m) for m in RESOLVE_MARKERS) + ")")

    # The resolution has to come before the first request. A UA resolved after a scanner has already run is a
    # report, not a guard.
    if resolve_index is not None:
        for index, step in enumerate(steps):
            body = str(step.get("run") or "")
            hits = [t for t in WRAPPED if _invokes(body, t)]
            if hits and index < resolve_index:
                problems.append(f"step {str(step.get('name') or '?')[:60]!r} runs {', '.join(hits)} before the "
                                f"programme's user agent is resolved")
                break

    lib_text = lib.read_text(encoding="utf-8", errors="replace")
    missing_wrap = [t for t in WRAPPED if not re.search(rf"^{re.escape(t)}\(\)", lib_text, re.M)]
    if missing_wrap:
        problems.append(f"{LIB} does not wrap: {', '.join(missing_wrap)}")

    steps_without_lib = []
    for s in steps:
        body = str(s.get("run") or "")
        if not body:
            continue
        hits = [t for t in WRAPPED if _invokes(body, t)]
        if hits and LIB not in body:
            steps_without_lib.append({"step": str(s.get("name") or s.get("id") or "?")[:90], "tools": hits})
    if steps_without_lib:
        problems.append(f"{len(steps_without_lib)} step(s) invoke a wrapped tool without sourcing {LIB}")

    return {"ok": not problems, "problems": problems, "wrapped": list(WRAPPED),
            "unwrapped": UNWRAPPED, "steps_without_lib": steps_without_lib,
            "hardcoded_ua_lines": hardcoded}


def render(result: dict) -> str:
    lines = ["UA coverage: " + ("every wrapped tool is covered" if result["ok"] else "NOT covered"),
             f"  wrapped ({len(result['wrapped'])}): {', '.join(result['wrapped'])}"]
    for tool, why in (result.get("unwrapped") or {}).items():
        lines.append(f"  not wrapped: {tool} - {why}")
    for step in result.get("steps_without_lib") or []:
        lines.append(f"  step without {LIB}: {step['step']} ({', '.join(step['tools'])})")
    for problem in result.get("problems") or []:
        lines.append(f"  PROBLEM: {problem}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workflow", default=".github/workflows/zero-track-hunter.yml")
    ap.add_argument("--lib", default=LIB)
    ap.add_argument("--report", help="write the audit as JSON here")
    ap.add_argument("--enforce", action="store_true", help="exit 1 when the audit finds a problem")
    a = ap.parse_args(argv)
    result = audit(Path(a.workflow), Path(a.lib))
    print(render(result))
    if a.report:
        Path(a.report).parent.mkdir(parents=True, exist_ok=True)
        Path(a.report).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 1 if (a.enforce and not result["ok"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""dataflow_gate - read the gap table, and refuse a new silent gap.

D-19: `scripts/build_dataflow.py` produces `docs/DATAFLOW_GRAPH.json`, which names every file a step writes that
nothing reads (61 of them), every file a step reads that nothing writes (37), and every step that reads a file before
the step that writes it (5). Nothing read that table, so it was a document rather than a check, and a new silent gap
would have joined the sixty-one without anyone noticing.

`build_dataflow.py --check` refuses while any gap exists, which is why nobody could use it: it was red on the day it
was written and has stayed red. This gate is the version that can be green and still mean something. It compares the
graph against `docs/DATAFLOW-BASELINE.json`, which lists the gaps that already exist with an owner and a reason, and
refuses:

  * a gap that is not in the baseline - a new step writes a file nobody reads, or reads one nobody writes;
  * a baseline entry that is no longer a gap - the baseline is stale, and a stale debt list quietly stops covering
    what it claims to cover;
  * a baseline entry with no reason - "accepted" without a sentence is the same as unreviewed.

It prints the debt it carries, so the sixty-one stay visible rather than becoming the background.

Usage
  python3 scripts/dataflow_gate.py --check          # exit 1 on a new gap, a stale entry or a missing reason
  python3 scripts/dataflow_gate.py --write-baseline  # rewrite the baseline from the tree, keeping written reasons
  python3 scripts/dataflow_gate.py --prove           # the planted cases, including the two that must refuse
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

import build_dataflow  # noqa: E402

WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
BASELINE = REPO / "docs" / "DATAFLOW-BASELINE.json"
UNREVIEWED = "unreviewed"


def graph(workflow: Path) -> dict:
    return build_dataflow.to_json(build_dataflow.scan_workflow(workflow))


def gaps(report: dict) -> dict[str, set[str]]:
    """The three classes, each as a set of names that are stable enough to baseline."""
    return {
        "dead_outputs": {d["file"] for d in report.get("dead_outputs") or []},
        "phantom_inputs": {d["file"] for d in report.get("phantom_inputs") or []},
        "order_violations": {
            "%s -> %s" % (o.get("file"), o.get("read_by"))
            for o in report.get("order_violations") or []
        },
    }


def load(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def compare(found: dict[str, set[str]], baseline: dict) -> tuple[list[str], list[str], list[str]]:
    new, stale, unexplained, expired = [], [], [], []
    for kind, names in found.items():
        accepted = baseline.get(kind) or {}
        for name in sorted(names - set(accepted)):
            new.append("%s: %s" % (kind, name))
        for name in sorted(set(accepted) - names):
            stale.append("%s: %s" % (kind, name))
        for name in sorted(names & set(accepted)):
            entry = accepted.get(name) or {}
            reason = str(entry.get("reason") or "").strip()
            if not reason or reason == UNREVIEWED:
                unexplained.append("%s: %s" % (kind, name))
                continue
            # the estate's other allow-lists refuse an entry whose review date has passed: a debt line nobody
            # revisits is a red, not a permanent acceptance.
            when = str(entry.get("review") or "").strip()
            if when and when < datetime.date.today().isoformat():
                expired.append("%s: %s (review was %s)" % (kind, name, when))
    return new, stale, unexplained, expired


def write_baseline(found: dict[str, set[str]], previous: dict) -> dict:
    out = {"_what": "Every dataflow gap this estate knows about, with who owns it and why it is still there. "
                    "scripts/dataflow_gate.py refuses a gap that is not here, an entry that is no longer a gap, "
                    "and an entry whose reason is missing or still 'unreviewed'.",
           "generated_by": "scripts/dataflow_gate.py --write-baseline"}
    for kind, names in found.items():
        out[kind] = {}
        for name in sorted(names):
            prior = (previous.get(kind) or {}).get(name) or {}
            out[kind][name] = {"reason": prior.get("reason") or UNREVIEWED,
                               "owner": prior.get("owner") or "",
                               "review": prior.get("review") or ""}
    return out


def check(workflow: Path, baseline_path: Path) -> tuple[int, list[str]]:
    found = gaps(graph(workflow))
    baseline = load(baseline_path)
    new, stale, unexplained, expired = compare(found, baseline)
    total = sum(len(v) for v in found.values())
    accepted = sum(len(baseline.get(k) or {}) for k in found)
    lines = ["dataflow-gate  %s  %d gap(s) found, %d accepted in the baseline, %d unreviewed"
             % ("REFUSED" if (new or stale or unexplained or expired) else "CLEAN", total, accepted, len(unexplained))]
    for name in new:
        lines.append("  red: %s is a new gap: a step writes a file nothing reads, or reads one nothing writes" % name)
    for name in stale:
        lines.append("  red: %s is in the baseline and is no longer a gap - the baseline is stale" % name)
    for name in expired[:10]:
        lines.append("  red: %s is accepted past its review date - review it or drop it" % name)
    for name in unexplained[:10]:
        lines.append("  red: %s is accepted with no reason; write one in docs/DATAFLOW-BASELINE.json" % name)
    if len(unexplained) > 10:
        lines.append("  red: ... and %d more accepted with no reason" % (len(unexplained) - 10))
    if not baseline:
        lines.append("  note: no baseline at %s - run --write-baseline once and write the reasons" % baseline_path)
    return (0 if not (new or stale or unexplained or expired) else 1), lines


def prove() -> int:
    cases = []
    found = {"dead_outputs": {"a.txt"}, "phantom_inputs": set(), "order_violations": set()}
    base = {"dead_outputs": {"a.txt": {"reason": "a step that feeds the report only", "owner": "x", "review": "d"}}}
    cases.append(("a gap the baseline already carries with a reason passes",
                  compare(found, base)[:3] == ([], [], [])))
    cases.append(("a gap that is not in the baseline is named as new",
                  compare({"dead_outputs": {"a.txt", "b.txt"}, "phantom_inputs": set(), "order_violations": set()},
                          base)[0] == ["dead_outputs: b.txt"]))
    cases.append(("a baseline entry that is no longer a gap is stale",
                  compare({"dead_outputs": set(), "phantom_inputs": set(), "order_violations": set()}, base)[1]
                  == ["dead_outputs: a.txt"]))
    cases.append(("an accepted gap with no reason is refused",
                  compare(found, {"dead_outputs": {"a.txt": {"reason": ""}}})[2] == ["dead_outputs: a.txt"]))
    cases.append(("an accepted gap still marked unreviewed is refused",
                  compare(found, {"dead_outputs": {"a.txt": {"reason": UNREVIEWED}}})[2] == ["dead_outputs: a.txt"]))
    cases.append(("an accepted gap whose review date has passed is refused",
                  compare(found, {"dead_outputs": {"a.txt": {"reason": "r", "review": "2020-01-01"}}})[3]
                  == ["dead_outputs: a.txt (review was 2020-01-01)"]))
    cases.append(("an accepted gap with a future review date passes",
                  compare(found, {"dead_outputs": {"a.txt": {"reason": "r", "review": "2099-01-01"}}})[:3]
                  == ([], [], [])))
    rebuilt = write_baseline({"dead_outputs": {"a.txt", "b.txt"}}, base)
    cases.append(("--write-baseline keeps a written reason and marks the new one unreviewed",
                  rebuilt["dead_outputs"]["a.txt"]["reason"] == "a step that feeds the report only"
                  and rebuilt["dead_outputs"]["b.txt"]["reason"] == UNREVIEWED))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "base.json"
        path.write_text(json.dumps({"dead_outputs": {"zzz.txt": {"reason": "r"}}}), encoding="utf-8")
        rc, lines = check(WORKFLOW, path)
        cases.append(("the live workflow refuses a baseline that does not cover it", rc == 1))
    bad = 0
    for name, ok in cases:
        print("%s  %s" % ("ok  " if ok else "FAIL", name))
        bad += 0 if ok else 1
    print("dataflow-gate  prove  %d/%d cases hold" % (len(cases) - bad, len(cases)))
    return 0 if not bad else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Read the dataflow gap table and refuse a new silent gap.")
    ap.add_argument("--workflow", default=str(WORKFLOW))
    ap.add_argument("--baseline", default=str(BASELINE))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--prove", action="store_true")
    a = ap.parse_args(argv)
    if a.prove:
        return prove()
    if a.write_baseline:
        found = gaps(graph(Path(a.workflow)))
        out = write_baseline(found, load(Path(a.baseline)))
        Path(a.baseline).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        total = sum(len(v) for v in found.values())
        print("wrote %s with %d gap(s)" % (a.baseline, total))
        return 0
    rc, lines = check(Path(a.workflow), Path(a.baseline))
    print("\n".join(lines))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

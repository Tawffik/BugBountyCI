#!/usr/bin/env python3
"""One summary row per run, so a run leaves a record in the repository and not only in an artifact.

The handoff (`agent-handoff/<target>/`) carries assets, leads and evidence. It is uploaded with the
run and kept for five days, and it is never committed - correctly, because it carries target data.
What was missing is the line that survives it: which run, which target, how much came out, and the
link. That is all this writes.

    # in the run: one row into the results tree, which the artifact keeps
    python3 scripts/handoff_index.py --handoff agent-handoff/superdrug.com \
        --target superdrug.com --run-url "$RUN_URL" --out "$RD/run-summary.json"

    # when a lane picks a run up: append it to the tracked index
    python3 scripts/handoff_index.py --handoff agent-handoff/superdrug.com \
        --target superdrug.com --run-url "$RUN_URL" --repo .

Counts only. No host, no URL, no lead title, no evidence body: the row says how much, never what.

Exit 0 row written, 2 the handoff directory is not there (nothing to summarise, and that is not a pass
on the run - the caller reports it).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROW_FIELDS = ("run", "target", "run_url", "assets", "leads", "evidence", "phases", "artifact_kept")


def _count_jsonl(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return None


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def summarise(handoff, target, run_url):
    """A row of counts. Never a host, a URL, a lead title or an evidence body."""
    meta = _load_json(os.path.join(handoff, "run_meta.json")) or {}
    profile = _load_json(os.path.join(handoff, "target_profile.json")) or {}
    evidence = _load_json(os.path.join(handoff, "evidence.json"))
    # `phases` is a key no producer writes. scripts/export_agent_handoff.py writes `phase_health` and
    # `x.phase_health_raw`, so `meta.get("phases")` was always absent and `or {}` turned that absence into a zero:
    # run 50057082301 printed "phases": 0 beside 36 phase records, and beside leads: 0 and evidence: 0 that read as
    # the same kind of fact. Count what the exporter does write, and keep None for "nobody recorded it" - a key no
    # producer writes says nothing about the run.
    phases = meta.get("phases") or profile.get("phases")
    if phases is None:
        phases = meta.get("phase_health") or (meta.get("x") or {}).get("phase_health_raw")
    if isinstance(phases, list):
        phases = {p.get("name", "?"): p.get("status", "?") for p in phases if isinstance(p, dict)}
    return {
        "run": meta.get("run_id") or meta.get("timestamp") or meta.get("run") or "",
        "target": target,
        "run_url": run_url,
        "assets": _count_jsonl(os.path.join(handoff, "assets.jsonl")),
        "leads": _count_jsonl(os.path.join(handoff, "leads.jsonl")),
        "evidence": (len(evidence) if isinstance(evidence, list) else
                     (len(evidence.get("items", [])) if isinstance(evidence, dict) else None)),
        "phases": (len(phases) if isinstance(phases, dict) else None),
        "artifact_kept": True,
    }


def render_markdown(row):
    def n(v):
        # A count nobody recorded is not a zero: on run 50057082301 `leads: 0, evidence: 0, phases: 0` read as three
        # facts and only two of them were.
        return "not recorded" if v is None else str(v)
    link = row["run_url"] or ""
    return "| %s | %s | %s | %s | %s | %s | %s |" % (
        row["run"] or "-", row["target"], n(row["assets"]), n(row["leads"]), n(row["evidence"]),
        n(row["phases"]), link)


def append_to_repo(row, repo):
    runs = os.path.join(repo, "runs")
    os.makedirs(runs, exist_ok=True)
    jsonl = os.path.join(runs, "handoff-index.jsonl")
    with open(jsonl, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True) + "\n")
    md = os.path.join(runs, "HANDOFF-INDEX.md")
    new = not os.path.isfile(md)
    with open(md, "a", encoding="utf-8") as fh:
        if new:
            fh.write("# Handoff index - one row per run\n\n"
                     "Written by `scripts/handoff_index.py`. Counts only: no host, no URL, no lead title, "
                     "no evidence body. The artifact carries the detail and expires in five days; this row "
                     "is what survives it.\n\n"
                     "| run | target | assets | leads | evidence | phases | run |\n"
                     "| --- | --- | --- | --- | --- | --- | --- |\n")
        fh.write(render_markdown(row) + "\n")
    return jsonl, md


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--handoff", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--run-url", default="")
    ap.add_argument("--out", help="write the row as JSON here (the artifact copy)")
    ap.add_argument("--repo", help="append the row to runs/ in this checkout")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.handoff):
        print("no handoff at %s: nothing to summarise" % args.handoff)
        return 2

    row = summarise(args.handoff, args.target, args.run_url)
    line = render_markdown(row)
    print(line)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(row, indent=2, sort_keys=True) + "\n")
        print("wrote %s" % args.out)
    if args.repo:
        jsonl, md = append_to_repo(row, args.repo)
        print("appended to %s and %s" % (jsonl, md))
    return 0


if __name__ == "__main__":
    sys.exit(main())

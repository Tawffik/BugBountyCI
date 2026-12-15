#!/usr/bin/env python3
"""Did the workflow's last run actually start?

A gate that exists in a file and not in reality is the most expensive kind of failure,
because everything downstream reads it as enforced. Measured on 2026-12-16: zero-track-harness
has four active workflows and no job has started in it since 2026-12-05 - each run completes in
about two seconds with zero steps, which is the account's Actions spending limit, not the
workflow. Nothing in the repository said so; `stages.yml` mentioned it in a comment and the API
was the only thing that could prove it.

So: for each workflow, read its last run and count the steps in its jobs.

    python3 scripts/ci_liveness.py --repo Tawffik/zero-track-harness [--repo ...]

Verdicts, per workflow:
  RAN            the last run had steps; its conclusion is the run's own business
  ZERO STEPS     the last run exists and no step ever executed - the runner did not start
  NEVER RUN      the workflow exists and has no run at all

Exit 0 when every workflow's last run had steps, 1 when any did not, 2 when the API could not
be read (never 0: an unreadable answer is not a clean one).

Token: GITHUB_TOKEN or GH_TOKEN in the environment, read-only scope is enough.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

API = "https://api.github.com"


def get(path: str, token: str) -> dict:
    req = urllib.request.Request(API + path, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "ci-liveness",
    })
    with urllib.request.urlopen(req, timeout=30) as fh:
        return json.load(fh)


def audit(repo: str, token: str) -> list[dict]:
    out = []
    flows = get("/repos/%s/actions/workflows" % repo, token).get("workflows") or []
    for wf in flows:
        row = {"repo": repo, "workflow": wf.get("name"), "state": wf.get("state"),
               "last_run": None, "conclusion": None, "steps": None, "verdict": "NEVER RUN"}
        runs = get("/repos/%s/actions/workflows/%s/runs?per_page=1" % (repo, wf.get("id")), token)
        run_list = runs.get("workflow_runs") or []
        if run_list:
            run = run_list[0]
            row["last_run"] = run.get("created_at")
            row["conclusion"] = run.get("conclusion") or run.get("status")
            jobs = get("/repos/%s/actions/runs/%s/jobs" % (repo, run.get("id")), token).get("jobs") or []
            steps = sum(len(j.get("steps") or []) for j in jobs)
            row["steps"] = steps
            row["verdict"] = "RAN" if steps else "ZERO STEPS"
        out.append(row)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", action="append", required=True, help="owner/name, repeatable")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token:
        print("cannot read the API: GITHUB_TOKEN/GH_TOKEN is not set, so no workflow was "
              "measured. This is not a pass.", file=sys.stderr)
        return 2
    rows = []
    try:
        for repo in a.repo:
            rows.extend(audit(repo, token))
    except Exception as exc:  # network, auth, rate limit: all "not measured"
        print("cannot read the API: %s. No workflow was measured; this is not a pass." % exc,
              file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print("%-28s %-28s %-10s %-22s steps=%s" % (
                r["repo"].split("/")[-1], r["workflow"], r["verdict"], r["last_run"], r["steps"]))
    dead = [r for r in rows if r["verdict"] != "RAN"]
    print("")
    print("%d workflow(s) across %d repo(s): %d whose last run never started a step"
          % (len(rows), len(a.repo), len(dead)))
    return 0 if not dead else 1


if __name__ == "__main__":
    sys.exit(main())

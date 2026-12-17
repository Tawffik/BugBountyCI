#!/usr/bin/env python3
"""model_door_audit - which steps reach a model through the door, and which still carry their own provider call.

The door only counts if the phases use it. This reads the workflow and reports, per step, whether it calls
`model_call.call(` and how many provider hosts it names itself. A step that names a provider host is a step whose
call no gate at a step number can see.

    python3 scripts/model_door_audit.py --workflow .github/workflows/zero-track-hunter.yml
    python3 scripts/model_door_audit.py --check      # exit 1 while any step still calls a provider directly

Exit: 0 every model call goes through the door, 1 at least one step still calls a provider itself, 2 no steps found.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

PROVIDER_HOSTS = ("api.groq.com", "api.cerebras.ai", "generativelanguage.googleapis.com", "api.anthropic.com",
                  "openrouter.ai", "api.openai.com", "api.tokenrouter.com", "api.experientiallabs.ai")


def steps(path: str) -> list:
    lines = open(path, encoding="utf-8").read().split("\n")
    out, cur = [], None
    for i, line in enumerate(lines, 1):
        m = re.match(r"^      - name:\s*(.*)$", line)
        if m:
            cur = {"name": m.group(1).strip().strip('"'), "line": i, "id": "", "body": []}
            out.append(cur)
            continue
        if cur is None:
            continue
        m2 = re.match(r"^        id:\s*(\S+)\s*$", line)
        if m2 and not cur["id"]:
            cur["id"] = m2.group(1)
        cur["body"].append(line)
    return out


def audit(path: str) -> list:
    rows = []
    for s in steps(path):
        body = "\n".join(s["body"])
        hosts = sorted({h for h in PROVIDER_HOSTS if h in body})
        door = body.count("model_call.call(")
        if not hosts and not door:
            continue
        rows.append({"step": s["id"] or s["name"][:40], "name": s["name"][:60], "line": s["line"],
                     "door_calls": door, "provider_hosts": hosts,
                     "verdict": ("door" if door and not hosts else
                                 "both" if door and hosts else "direct")})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workflow", default=".github/workflows/zero-track-hunter.yml")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = audit(a.workflow)
    direct = [r for r in rows if r["verdict"] != "door"]
    if a.json:
        print(json.dumps({"steps": rows, "through_door": len(rows) - len(direct), "direct": len(direct)}, indent=2))
    else:
        for r in rows:
            print(f"{r['verdict']:7s} door_calls={r['door_calls']} provider_hosts={len(r['provider_hosts'])} "
                  f"{r['step']} (line {r['line']})")
        print(f"\n{len(rows) - len(direct)} step(s) through the door, {len(direct)} still calling a provider directly")
    if not rows:
        return 2
    if a.check and direct:
        for r in direct:
            print(f"::error::{r['step']} calls a provider itself ({len(r['provider_hosts'])} host(s)); "
                  f"no gate at a step number can see that call", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

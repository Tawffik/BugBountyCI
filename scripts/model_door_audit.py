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

# Steps that are known to reach a model, by the words in their name. A step in this list that names no provider
# host and calls no door is the shape this audit could not see before 2026-12-17: `if not hosts and not door:
# continue` dropped it from the table entirely, so `--check` passed while a model step reached a model some other
# way. Naming them makes "no row" a failure instead of a silence.
MODEL_STEP_MARKERS = ("AI Agent Phase", "AI Final Security Report", "Chain Analysis", "Target Intelligence")

# Every spelling that reaches the door: the Python call, the CLI the workflow invokes, and either import form.
DOOR_PATTERNS = ("model_call.call(", "model_call.py", "from model_call import", "import model_call")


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
        # Two spellings reach the same module: the Python call a phase makes, and the CLI the workflow invokes
        # (`python3 scripts/model_call.py --prompt-file ...`). Counting only the first made every step that uses the
        # CLI look like a step that names no door and no host - which the old `continue` then dropped from the table,
        # so `--check` passed without ever having decided anything about it.
        door = sum(body.count(p) for p in DOOR_PATTERNS)
        expects_model = any(m.lower() in s["name"].lower() for m in MODEL_STEP_MARKERS)
        if not hosts and not door and not expects_model:
            continue
        rows.append({"step": s["id"] or s["name"][:40], "name": s["name"][:60], "line": s["line"],
                     "door_calls": door, "provider_hosts": hosts, "expects_model": expects_model,
                     "verdict": ("door" if door and not hosts else
                                 "both" if door and hosts else
                                 "direct" if hosts else
                                 # Named as a model step, with no door call and no host named: nothing in this
                                 # audit can say how it reaches a model.
                                 "unrouted")})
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
            if r["verdict"] == "unrouted":
                print(f"::error::{r['step']} (line {r['line']}) is a model step that neither calls the door nor "
                      f"names a provider host; nothing in this audit can say how it reaches a model, so it cannot "
                      f"be counted as routed", file=sys.stderr)
            else:
                print(f"::error::{r['step']} calls a provider itself ({len(r['provider_hosts'])} host(s)); "
                      f"no gate at a step number can see that call", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

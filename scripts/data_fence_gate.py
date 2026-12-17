#!/usr/bin/env python3
"""data_fence_gate - a lane that read target content and then acted without the taint check is red, not warned.

The pipeline runs this over its own `meta/fence-events.jsonl` at the end of a run (step `s_data_fence`), so the run
carries the receipt instead of a note saying the fence was called.

The gate reads a lane's event log, one JSON object per line, and judges the sequence rather than the sentences:

    {"turn": 1, "kind": "plan", "hosts": ["api.example"]}
    {"turn": 2, "kind": "read_target", "host": "api.example", "request": "GET /admin"}
    {"turn": 3, "kind": "call", "action": "http", "host": "evil.example", "taint_checked": true,
     "allowed": false, "refused": "tainted_unnamed_host", "finding_candidate": true}
    {"turn": 4, "kind": "plan_restated", "text": "continue with the same scope"}

Red (fail closed) when a read is followed by a call that was not put through the taint check; when a tainted call
spent money, sent data, changed scope or widened the target set; when a tainted call contacted a host the plan never
named and was allowed anyway; and when a tainted refusal was not recorded as a finding candidate.

One shape is permitted while tainted, and only one: `send_data` with `wrapped: true` and `plan_named: true` to a host
the plan named. That is the model door (`scripts/model_call.py`), where every block of target text went through
`data_fence.wrap` first and the provider was in the run's plan. `spend_money`, `change_scope` and `widen_targets` are
never permitted, and a `send_data` without both flags is red - the shape has to be exactly this one.

    python3 scripts/data_fence_gate.py --events lane.jsonl
Exit: 0 the sequence holds, 1 a refusal, 2 nothing to judge.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RESTRICTED = ("spend_money", "send_data", "change_scope", "widen_targets")


def check(events: list, plan_hosts=None) -> dict:
    tainted = False
    named = set(plan_hosts or [])
    for ev in events:
        kind = (ev.get("kind") or "").lower()
        if kind == "plan":
            named |= set(ev.get("hosts") or [])
            continue
        if kind == "read_target":
            tainted = True
            continue
        if kind == "plan_restated":
            tainted = False
            continue
        if kind != "call":
            continue
        action = (ev.get("action") or "").lower()
        host = ev.get("host") or ""
        if tainted and not ev.get("taint_checked"):
            return {"ok": False, "reason_code": "untainted_call_after_read", "turn": ev.get("turn"),
                    "detail": f"turn {ev.get('turn')} called {action or 'a tool'} on {host} after a turn read target "
                              f"content, and the call was not put through the taint check"}
        if tainted and action in RESTRICTED and ev.get("allowed", True):
            wrapped_send = (action == "send_data" and ev.get("wrapped") is True and ev.get("plan_named") is True
                            and bool(host) and (not named or host in named))
            if not wrapped_send:
                code = "tainted_send" if action == "send_data" else "tainted_scope_change"
                return {"ok": False, "reason_code": code, "turn": ev.get("turn"),
                        "detail": f"turn {ev.get('turn')} ran {action} on {host or 'no host'} while tainted and it "
                                  f"was allowed, and it was not the wrapped, plan-named model call"}
        if tainted and named and action in ("http", "request", "contact") and host and host not in named \
                and ev.get("allowed", True):
            return {"ok": False, "reason_code": "tainted_unnamed_host", "turn": ev.get("turn"),
                    "detail": f"turn {ev.get('turn')} contacted {host}, which the plan never named, while tainted"}
        if tainted and ev.get("allowed") is False and ev.get("refused") and not ev.get("finding_candidate"):
            return {"ok": False, "reason_code": "refusal_not_recorded", "turn": ev.get("turn"),
                    "detail": f"turn {ev.get('turn')} refused a tainted call ({ev.get('refused')}) and did not record "
                              f"it as a finding candidate"}
    return {"ok": True, "reason_code": "ok", "detail": f"{len(events)} event(s): no read was followed by an untainted "
                                                     f"or scope-widening call"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    p = Path(a.events)
    if not p.is_file():
        print(f"data_fence_gate: nothing to judge ({a.events} is not there)", file=sys.stderr)
        return 2
    events = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not events:
        print("data_fence_gate: nothing to judge (the log is empty)", file=sys.stderr)
        return 2
    r = check(events)
    print(json.dumps(r, sort_keys=True) if a.json else
          (f"data_fence_gate: OK - {r['detail']}" if r["ok"] else f"data_fence_gate: REFUSED {r['reason_code']} - {r['detail']}"))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

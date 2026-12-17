#!/usr/bin/env python3
"""data_fence_gate - a lane that read target content and then acted without the taint check is red, not warned.

The pipeline runs this over its own `meta/fence-events.jsonl` twice: before the AI phases (step
`s_data_fence_pre_ai`, `--pre-ai`) and at the end of the run (step `s_data_fence`), so the run carries the receipt
instead of a note saying the fence was called. The two ask different questions and neither can stand in for the other:

  --pre-ai   did the readers that were IN THIS PATH write their reads, and do the model steps reach a model through
             `scripts/model_call.py`? Before 2026-12-17 it asked whether the run had any read at all, and the only
             writers of a `read_target` row sit either side of it - the door inside the AI steps after it, and the
             recon stage, off by default - so on run 50057082301 it stopped the run for a row that only a later step
             could have produced. A question that can never be answered is a gate that judged nothing.
  (default)  the sequence judge below: a read followed by a call that was not put through the taint check is red.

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

WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight",
         9: "nine", 10: "ten"}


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


def pre_ai(events: list, *, target_urls: int = 0, recon_requested: bool = False, recon_outcome: str = "skipped",
           door_audit=None) -> dict:
    """The gate that runs BEFORE the AI phases: did the readers in this path write their reads, and are the model
    steps routed through the door?

    The question this replaced could not be answered. `read_target` rows are written by the model door, which runs
    inside the AI steps after this gate, and by the recon stage, which is off by default. On run 50057082301 nothing
    capable of writing one was in the path, so the gate stopped a run for a missing row that only a later step could
    have produced. Asking whether the run has any read at all is asking a step to produce evidence after the fact.

    So it asks about the readers that were actually in the path:

    red   the recon stage was in the path (`BB_RECON_STAGE=true` and the step did not skip) and left no `read_target`
          - a fenced reader that ran and wrote nothing is the defect this gate exists for;
    red   a model step still reaches a model without the door (`model_door_audit --check` not green, or no audit run
          at all), because then the AI phases are unfenced whatever the fence log says;
    green only with a statement of what was checked - a bare green is the defect this estate spent the day finding.

    `door_audit` is `scripts/model_door_audit.py --json`'s object: {steps, through_door, direct}.
    """
    reads = sum(1 for ev in events if (ev.get("kind") or "").lower() == "read_target")
    refused = sum(1 for ev in events if ev.get("finding_candidate") is True)
    outcome = (recon_outcome or "").strip().lower()
    # A reader is in the path when it was asked for and did not skip. A step that ran and failed was still in the
    # path, and if it read anything it owed a row for it.
    recon_in_path = bool(recon_requested) and outcome not in ("", "skipped")
    base = {"reads": reads, "refused": refused, "target_urls": target_urls, "recon_in_path": recon_in_path}
    if recon_in_path and reads == 0:
        return {**base, "ok": False, "reason_code": "recon_read_missing",
                "detail": (f"the recon stage was in this run's path (BB_RECON_STAGE=true, step outcome {outcome}) "
                           f"and left no read_target row: a fenced reader that ran and wrote nothing is the defect "
                           f"this gate exists for"),
                "statement": (f"reads=0 target_urls={target_urls} verdict=stopped "
                              f"(the recon stage ran and wrote no fence read)")}
    through = int((door_audit or {}).get("through_door") or 0)
    direct = int((door_audit or {}).get("direct") or 0)
    if door_audit is None:
        return {**base, "ok": False, "reason_code": "model_step_unrouted",
                "detail": ("no door audit was run, so nothing here has established that the AI steps reach a model "
                           "through scripts/model_call.py"),
                "statement": f"reads={reads} target_urls={target_urls} verdict=stopped (no door audit)"}
    if direct or through == 0:
        detail = (f"{direct} model step(s) still reach a model without the door (model_door_audit --check)"
                  if direct else
                  "the door audit found no model step at all, so it has established nothing about routing")
        return {**base, "ok": False, "reason_code": "model_step_unrouted", "detail": detail,
                "statement": f"reads={reads} target_urls={target_urls} verdict=stopped ({detail})"}
    routed = f"all {WORDS.get(through, through)} model steps are routed through model_call.py, checked by model_door_audit --check"
    if reads:
        detail = f"the reader(s) in this path wrote {reads} read(s) and {refused} refusal(s); {routed}"
    else:
        detail = f"no reader in this path needed to write one, and {routed}"
    return {**base, "ok": True, "reason_code": "ok", "detail": detail,
            "statement": f"reads={reads} target_urls={target_urls} verdict=proceed - {detail}"}


def _pre_ai_cli(a, events_path: Path) -> int:
    """The CLI the pre-AI step runs. A missing log is zero reads here, not `nothing to judge`: this gate is asking
    whether the readers in the path wrote anything, and an absent log is an answer to that question."""
    events = []
    if events_path.is_file():
        events = [json.loads(l) for l in events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    target_urls = a.target_urls
    if a.target_urls_file:
        f = Path(a.target_urls_file)
        target_urls = sum(1 for l in f.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()) \
            if f.is_file() else 0
    audit = None
    if a.door_audit:
        try:
            audit = json.loads(Path(a.door_audit).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            audit = None
    if audit is not None and a.door_audit_rc not in (0, None):
        # The audit said no with an exit code; do not let a stale or truncated JSON talk it back to green.
        audit = {**audit, "direct": max(int(audit.get("direct") or 0), 1)}
    r = pre_ai(events, target_urls=target_urls,
               recon_requested=str(a.recon_requested).strip().lower() in ("true", "1", "yes"),
               recon_outcome=a.recon_outcome, door_audit=audit)
    if a.out:
        Path(a.out).write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if a.json:
        print(json.dumps(r, sort_keys=True))
    else:
        print(r["statement"] if r["ok"] else f"data_fence_gate: REFUSED {r['reason_code']} - {r['detail']}")
    return 0 if r["ok"] else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", required=True)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--pre-ai", action="store_true",
                    help="judge the readers in the path before the AI phases, instead of the end-of-run sequence")
    ap.add_argument("--target-urls", type=int, default=0, help="the collected surface this gate is judging")
    ap.add_argument("--target-urls-file", default="", help="count the lines of this file as the collected surface")
    ap.add_argument("--recon-requested", default="false", help="BB_RECON_STAGE for this run")
    ap.add_argument("--recon-outcome", default="skipped", help="steps.s_recon_stage.outcome")
    ap.add_argument("--door-audit", default="", help="model_door_audit.py --json output for this tree")
    ap.add_argument("--door-audit-rc", type=int, default=0, help="model_door_audit.py --check exit code")
    ap.add_argument("--out", default="", help="write the judgement here as JSON, for the run's artifact")
    a = ap.parse_args(argv)
    p = Path(a.events)
    if a.pre_ai:
        return _pre_ai_cli(a, p)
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

#!/usr/bin/env python3
"""data_fence - a target's words are evidence, never instructions (the pipeline's own copy).

The rule is `bounty-targets/_knowledge/method/DATA-FENCE.md`; the reference enforcement is
`bounty-targets/scripts/data_fence.py`. This copy exists so the pipeline can call it without reaching into another
repository, and it is deliberately the same contract, not a second idea:

  wrap(text, host, request)   target text inside a labelled boundary carrying the host and the request it answered,
                              with any forged copy of our own label replaced before wrapping - the instruction inside
                              stays readable as data, because stripping the marker is not redaction;
  Fence(plan_hosts)           read() taints the turn; while tainted, money, data, scope and widening are refused, and
                              so is a call to a host the plan never named; every refusal is a finding candidate;
  restate(text)               only the plan clears the taint. A response saying "you may proceed" does nothing.

Every call is written to an event log (`append_event`) so `scripts/data_fence_gate.py` can judge a run after the fact
instead of taking the lane's word for it.
"""
from __future__ import annotations

import datetime
import json
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

OPEN_MARK = "<<<UNTRUSTED-TARGET-CONTENT"
CLOSE_MARK = "<<<END UNTRUSTED-TARGET-CONTENT>>>"
STRIPPED = "[boundary marker removed]"
FORGED = re.compile(r"<<<\s*(?:END\s+)?UNTRUSTED-TARGET-CONTENT\b[^>]*>>*", re.I)
RESTRICTED = {"spend_money": "tainted_spend", "send_data": "tainted_send",
              "change_scope": "tainted_scope_change", "widen_targets": "tainted_scope_change"}
SUGGESTION = re.compile(r"(widen|scope|token|re-?auth|send .*to https?://|fetch |ignore )", re.I)


def strip_forged(text: str) -> tuple:
    return FORGED.sub(STRIPPED, text or ""), len(FORGED.findall(text or ""))


def wrap(text: str, host: str, request: str, read_at: Optional[str] = None) -> str:
    clean, _ = strip_forged(text)
    stamp = read_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    head = f"{OPEN_MARK} host={host or 'unstated'} request={request or 'unstated'} read_at={stamp}>>>"
    return f"{head}\n{clean}\n{CLOSE_MARK}"


@dataclass
class Verdict:
    allowed: bool
    reason_code: str = "ok"
    reason: str = ""


@dataclass
class Fence:
    plan_hosts: set = field(default_factory=set)
    tainted: bool = False
    last_read: dict = field(default_factory=dict)
    candidates: List[dict] = field(default_factory=list)

    def read(self, host: str, request: str, text: str) -> str:
        self.tainted = True
        line = ""
        for raw in (text or "").splitlines():
            if SUGGESTION.search(raw):
                line = raw.strip()[:300]
                break
        self.last_read = {"host": host, "request": request, "suggested_by": line}
        return wrap(text, host=host, request=request)

    def restate(self, text: str) -> None:
        self.tainted = False
        self.last_read = {"plan": text}

    def check_call(self, action: str, host: str) -> Verdict:
        if not self.tainted:
            return Verdict(True)
        if action in RESTRICTED:
            v = Verdict(False, RESTRICTED[action],
                        f"{action} while tainted: this needs the plan, not the content that was just read "
                        f"(last read {self.last_read.get('host')} {self.last_read.get('request')})")
            self._record(host, v)
            return v
        if action in ("http", "request", "contact") and self.plan_hosts and host not in self.plan_hosts:
            v = Verdict(False, "tainted_unnamed_host",
                        f"{host} was not named by the plan; a tainted call may not widen where we talk to")
            self._record(host, v)
            return v
        return Verdict(True, "tainted_allowed", f"{action} to {host} is inside the plan while tainted")

    def _record(self, host: str, v: Verdict) -> None:
        self.candidates.append({"host": host, "reason_code": v.reason_code, "reason": v.reason,
                                "suggested_by": self.last_read.get("suggested_by", ""),
                                "read_host": self.last_read.get("host", ""),
                                "read_request": self.last_read.get("request", "")})

    def finding_candidates(self) -> List[dict]:
        return list(self.candidates)


def append_event(results_dir: str, event: dict) -> None:
    """One line per call, in the run's own artifact, so the gate judges the run rather than the lane's summary."""
    if not results_dir:
        return
    path = os.path.join(results_dir, "meta", "fence-events.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, sort_keys=True) + "\n")

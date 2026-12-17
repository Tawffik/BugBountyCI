#!/usr/bin/env python3
"""fence_http - the one door a target response comes through in this pipeline.

Every Python-side read of a target in the harness calls `fetch`. It puts the call through the fence first: a tainted
call that would widen the target set, spend, send data or change scope is refused, a tainted call to a host the plan
never named is refused, and each refusal is written to the run's `meta/fence-events.jsonl` as a finding candidate. A
call that goes ahead writes its own event and returns the body inside the fence, never raw.

    from data_fence import Fence
    from fence_http import fetch
    f = Fence(plan_hosts={"api.example"})
    body = fetch("https://api.example/admin", f, results_dir=rd, action="http")
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

import data_fence


def _host(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def fetch(url: str, fence: data_fence.Fence, *, results_dir: str = "", action: str = "http",
          timeout: int = 20, user_agent: str = "", method: str = "GET", runner=None) -> Optional[str]:
    """The fenced body, or None when the call was refused. A refusal is a recorded finding candidate, not an error."""
    host = _host(url)
    verdict = fence.check_call(action=action, host=host)
    if not verdict.allowed:
        data_fence.append_event(results_dir, {
            "kind": "call", "action": action, "host": host, "url": url, "taint_checked": True,
            "allowed": False, "refused": verdict.reason_code, "finding_candidate": True,
            "reason": verdict.reason, "suggested_by": fence.last_read.get("suggested_by", "")})
        return None
    if runner is not None:
        # A caller that already has a fetcher (a stubbed curl in a test, or curl with the pipeline's own flags) keeps
        # it; the fence is the check and the wrap around it, not a second HTTP client.
        ok, body, _err, code = runner(url)
        if not ok or not body:
            data_fence.append_event(results_dir, {"kind": "call", "action": action, "host": host, "url": url,
                                                  "taint_checked": True, "allowed": True, "error": "no body",
                                                  "status": code})
            return None
        wrapped = fence.read(host=host, request=f"{method} {url}", text=body)
        data_fence.append_event(results_dir, {"kind": "read_target", "host": host, "request": f"{method} {url}",
                                              "status": code, "bytes": len(body), "wrapped": True})
        return wrapped
    req = urllib.request.Request(url, method=method,
                                 headers={"User-Agent": user_agent or "zero-track-harness"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(200_000).decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        # An error body is target content too - a fake 403 is the shape the fence exists for.
        body = (e.read(200_000) or b"").decode("utf-8", "replace")
        status = e.code
    except Exception as exc:  # noqa: BLE001 - an unreachable host is not a fence failure
        data_fence.append_event(results_dir, {"kind": "call", "action": action, "host": host, "url": url,
                                              "taint_checked": True, "allowed": True, "error": type(exc).__name__})
        return None
    wrapped = fence.read(host=host, request=f"{method} {url}", text=body)
    data_fence.append_event(results_dir, {"kind": "read_target", "host": host, "request": f"{method} {url}",
                                          "status": status, "bytes": len(body), "wrapped": True})
    return wrapped

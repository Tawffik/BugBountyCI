#!/usr/bin/env python3
"""attempt_memory - what the hunt already tried, asked before it tries again.

The owner's own words: when we find something it comes back a duplicate. A queue that ranks a surface without
knowing what happened the last time it was tried is ranking decoration, and Co-RedTeam's ablation puts memory of
prior attempts above ten points of detection (arXiv 2602.02164).

Four fields, and the hunt writes three of them today: the request, its class, and the falsifier stated before the
first packet (`scripts/hunt_plan.py`). The fourth - the verdict - is written by whatever ran the request, and when
nothing records one the row stays `unmeasured`. That is deliberate: an attempt with no verdict is not a clean
surface, and a memory that reported it as clean would be the same defect as a stage that cannot see its subject.

  python3 scripts/attempt_memory.py ask --store attempts.jsonl --url https://h/api/x --class ssrf --json
  python3 scripts/attempt_memory.py record --store attempts.jsonl --plan hunt-plan.json
  python3 scripts/attempt_memory.py verdict --store attempts.jsonl --url https://h/api/x --class ssrf \
      --verdict negative --source results/123/leads.jsonl
  python3 scripts/attempt_memory.py summary --store attempts.jsonl

Exit: ask returns 0 when the surface is free or unmeasured, 3 when a verdict already exists on it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse

SCHEMA = "bounty-targets.attempt-memory.v1"
POSITIVE = ("positive", "confirmed", "reproduces", "holds", "found")
NEGATIVE = ("negative", "absent", "not present", "refused by the target")


def split(url):
    try:
        u = urllib.parse.urlparse(str(url or ""))
    except ValueError:
        return "", ""
    return (u.netloc or "").lower(), (u.path or "/")


def _norm(v):
    v = str(v or "").strip().lower()
    for words, state in ((POSITIVE, "positive"), (NEGATIVE, "negative")):
        if v in words or any(v.startswith(w) for w in words):
            return state
    return "unmeasured"


def load(store):
    rows = []
    if not store or not os.path.exists(store):
        return rows
    with open(store, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


def ask(rows, url, cls):
    """Has this surface been tried, for this class, and what happened? The one question the hunt asks."""
    host, path = split(url)
    cls = str(cls or "").strip().lower()
    mine = [r for r in rows
            if str(r.get("host") or "").lower() == host
            and str(r.get("path") or "/") == path
            and str(r.get("class") or "").lower() == cls]
    if not mine:
        return {"state": "clean", "record": None,
                "reads": "no attempt on %s%s for class %s in this store" % (host, path, cls or "(none)")}
    decided = [r for r in mine if r.get("verdict") in ("positive", "negative")]
    if decided:
        rec = decided[-1]
        return {"state": "duplicate", "record": rec,
                "reads": "this surface was tried for %s on %s and reached a %s verdict (%s)"
                         % (cls, rec.get("when") or "an earlier run", rec.get("verdict"),
                            rec.get("verdict_source") or rec.get("artifact") or "no source recorded")}
    rec = mine[-1]
    return {"state": "unmeasured", "record": rec,
            "reads": "tried on %s for %s and no verdict was recorded: an attempt without a verdict is not a clean "
                     "surface, so it is worth trying again with a falsifier that can settle it"
                     % (rec.get("when") or "an earlier run", cls)}


def record(store, plan, when=None):
    req = plan.get("request") or {}
    host, path = split(req.get("url"))
    row = {"schema": SCHEMA, "when": when or time.strftime("%Y-%m-%dT%H:%M:%S"),
           "host": host, "path": path, "method": req.get("method") or "GET",
           "class": (plan.get("class") or {}).get("id") or plan.get("queue_class") or "",
           "falsifier": plan.get("falsifier") or "",
           "source": (plan.get("class") or {}).get("card_source") or "",
           "verdict": "unmeasured", "verdict_source": "", "artifact": plan.get("artifact") or ""}
    os.makedirs(os.path.dirname(os.path.abspath(store)) or ".", exist_ok=True)
    with open(store, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def set_verdict(store, url, cls, verdict, source):
    """Write the verdict onto the newest attempt on that surface and class. Nothing else is touched."""
    host, path = split(url)
    cls = str(cls or "").strip().lower()
    rows = load(store)
    hit = None
    for r in reversed(rows):
        if (str(r.get("host") or "").lower() == host and str(r.get("path") or "/") == path
                and str(r.get("class") or "").lower() == cls):
            hit = r
            break
    if hit is None:
        return None
    hit["verdict"] = _norm(verdict)
    hit["verdict_source"] = source or ""
    with open(store, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return hit


def summary(rows):
    out = {"rows": len(rows), "positive": 0, "negative": 0, "unmeasured": 0, "surfaces": 0}
    out["surfaces"] = len({(r.get("host"), r.get("path"), r.get("class")) for r in rows})
    for r in rows:
        out[r.get("verdict") if r.get("verdict") in ("positive", "negative") else "unmeasured"] += 1
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="the hunt's memory of its own attempts")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("ask")
    a1.add_argument("--store", required=True)
    a1.add_argument("--url", required=True)
    a1.add_argument("--class", dest="cls", required=True)
    a1.add_argument("--json", action="store_true")
    a2 = sub.add_parser("record")
    a2.add_argument("--store", required=True)
    a2.add_argument("--plan", required=True)
    a3 = sub.add_parser("verdict")
    a3.add_argument("--store", required=True)
    a3.add_argument("--url", required=True)
    a3.add_argument("--class", dest="cls", required=True)
    a3.add_argument("--verdict", required=True)
    a3.add_argument("--source", default="")
    a4 = sub.add_parser("summary")
    a4.add_argument("--store", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "ask":
        ans = ask(load(a.store), a.url, a.cls)
        if a.json:
            print(json.dumps(ans, indent=1))
        else:
            print(ans["reads"])
        return 3 if ans["state"] == "duplicate" else 0
    if a.cmd == "record":
        plan = json.load(open(a.plan, encoding="utf-8"))
        row = record(a.store, plan)
        print("recorded %s %s%s for class %s" % (row["method"], row["host"], row["path"], row["class"]))
        return 0
    if a.cmd == "verdict":
        hit = set_verdict(a.store, a.url, a.cls, a.verdict, a.source)
        if hit is None:
            print("no attempt on %s for class %s to put a verdict on" % (a.url, a.cls), file=sys.stderr)
            return 1
        print("verdict %s on %s%s for class %s" % (hit["verdict"], hit["host"], hit["path"], hit["class"]))
        return 0
    s = summary(load(a.store))
    print("%d attempt(s) over %d surface(s): %d positive, %d negative, %d unmeasured"
          % (s["rows"], s["surfaces"], s["positive"], s["negative"], s["unmeasured"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

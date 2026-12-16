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
import hashlib
import json
import os
import sys
import time
import urllib.parse

SCHEMA = "bounty-targets.attempt-memory.v1"
POSITIVE = ("positive", "confirmed", "reproduces", "holds", "found")
# The plan a surface was tried with: a class, the technique inside it, and the instrument that sent it. Two attempts
# with the same three are the same attempt, and re-walking it costs time and produces the same nothing twice.
PLAN_FIELDS = ("class", "technique", "instrument")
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


def fingerprint(cls, technique, instrument):
    """What was tried, not just that something was. A different technique or instrument is a different plan."""
    return hashlib.sha1(("%s|%s|%s" % (str(cls or "").lower(), technique or "", instrument or ""))
                        .encode()).hexdigest()[:16]


def ask(rows, url, cls, technique=None, instrument=None):
    """Has this surface been tried, for this plan, and what happened? The one question the hunt asks.

    Three answers. `duplicate`: a verdict exists, positive or negative, and the surface is settled. `asked-no-proof`:
    tried, nothing was proved - re-tryable only when the plan differs, because re-walking the same plan costs time
    and produces the same nothing twice, while permanent suppression is worse: it hides a surface forever on the
    strength of one attempt that may have used the wrong tool. `clean`: nothing in the store touches it.
    """
    host, path = split(url)
    cls = str(cls or "").strip().lower()
    mine = [r for r in rows
            if str(r.get("host") or "").lower() == host
            and str(r.get("path") or "/") == path
            and str(r.get("class") or "").lower() == cls]
    if not mine:
        return {"state": "clean", "record": None, "retryable": True,
                "reads": "no attempt on %s%s for class %s in this store" % (host, path, cls or "(none)")}
    exceptions = [r for r in mine if r.get("kind") == "exception"]
    decided = [r for r in mine if r.get("verdict") in ("positive", "negative") and r.get("kind") != "exception"]
    if decided:
        rec = decided[-1]
        src = rec.get("verdict_source") or {}
        where = ("%s %s" % (src.get("path"), (src.get("sha256") or "")[:12])) if isinstance(src, dict) and src.get("path") \
            else (rec.get("artifact") or "no source recorded")
        extra = ("; %d report(s) disagree with it, recorded as exceptions" % len(exceptions)) if exceptions else ""
        return {"state": "duplicate", "record": rec, "exceptions": exceptions,
                "reads": "this surface was tried for %s on %s and reached a %s verdict (%s)%s"
                         % (cls, rec.get("when") or "an earlier run", rec.get("verdict"), where, extra)}
    tried = [r for r in mine if r.get("kind") != "exception"]
    rec = tried[-1] if tried else mine[-1]
    want = fingerprint(cls, technique, instrument)
    same = [r for r in tried if (r.get("fingerprint") or fingerprint(cls, r.get("technique"), r.get("instrument")))
            == want]
    differs = [f for f in ("technique", "instrument")
               if str(rec.get(f) or "").lower() != str({"technique": technique, "instrument": instrument}
                                                       .get(f) or "").lower()]
    if same:
        return {"state": "asked-no-proof", "record": same[-1], "retryable": False, "differs": [],
                "reads": "asked on %s with this same plan (%s) and nothing was proved: re-walking it would produce "
                         "the same nothing. A different technique inside %s, or a new instrument, makes it "
                         "re-tryable" % (same[-1].get("when") or "an earlier run",
                                          ", ".join("%s=%s" % (k, v) for k, v in
                                                    (("technique", technique), ("instrument", instrument)) if v)
                                          or "no technique or instrument recorded", cls)}
    return {"state": "asked-no-proof", "record": rec, "retryable": True, "differs": differs,
            "reads": "asked on %s and nothing was proved; the plan differs (%s), so it is re-tryable with a "
                     "falsifier that can settle it"
                     % (rec.get("when") or "an earlier run",
                        ", ".join(differs) if differs else "a different plan")}


def technique_of(plan):
    """What within the class the attempt used: the queue row's instrument, or the class's."""
    q = plan.get("queue_row") or {}
    return str(q.get("instrument") or (plan.get("class") or {}).get("instrument") or "").strip()


def instrument_of(plan):
    """The tool that sent it. The class map names one; a plan that names none is recorded as naming none."""
    return str((plan.get("class") or {}).get("instrument") or plan.get("instrument") or "").strip()


def record(store, plan, when=None):
    req = plan.get("request") or {}
    host, path = split(req.get("url"))
    row = {"schema": SCHEMA, "when": when or time.strftime("%Y-%m-%dT%H:%M:%S"),
           "host": host, "path": path, "method": req.get("method") or "GET",
           "class": (plan.get("class") or {}).get("id") or plan.get("queue_class") or "",
           "technique": technique_of(plan),
           "instrument": instrument_of(plan),
           "falsifier": plan.get("falsifier") or "",
           "source": (plan.get("class") or {}).get("card_source") or "",
           "verdict": "unmeasured", "verdict_source": "", "artifact": plan.get("artifact") or ""}
    row["fingerprint"] = fingerprint(row["class"], row["technique"], row["instrument"])
    os.makedirs(os.path.dirname(os.path.abspath(store)) or ".", exist_ok=True)
    with open(store, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def _source(source, kind="validation"):
    """The validation artifact's identity and hash, never a sentence about it.

    The verdict's source is the validation output and not the lead or the report: the validation output is the only
    one of the three that carries a control and a falsifier verdict, so it is the only one that can say what was
    measured. A lead is a candidate by definition; a report is written to persuade and is rewritable after the fact.
    Recording the hash is what makes a later disagreement checkable instead of arguable.
    """
    if not source:
        return {"kind": kind, "path": "", "sha256": ""}
    path = str(source)
    sha = ""
    try:
        with open(path, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        sha = ""
    return {"kind": kind, "path": path, "sha256": sha}


def set_verdict(store, url, cls, verdict, source, kind="validation"):
    """Write the verdict onto the newest attempt on that surface and class. Nothing else is touched."""
    host, path = split(url)
    cls = str(cls or "").strip().lower()
    rows = load(store)
    hit = None
    for r in reversed(rows):
        if (str(r.get("host") or "").lower() == host and str(r.get("path") or "/") == path
                and str(r.get("class") or "").lower() == cls and r.get("kind") != "exception"):
            hit = r
            break
    if hit is None:
        # A validation can settle a surface the hunt never planned here (another lane's run, an earlier week).
        # Recording it is the point of a memory: refusing to learn it because the plan is missing would leave the
        # store blind to exactly the duplicates it exists to catch.
        hit = {"schema": SCHEMA, "when": time.strftime("%Y-%m-%dT%H:%M:%S"), "host": host, "path": path,
               "method": "GET", "class": cls, "falsifier": "", "source": "", "verdict": "unmeasured",
               "verdict_source": {}, "artifact": ""}
        rows.append(hit)
    hit["verdict"] = _norm(verdict)
    hit["verdict_source"] = _source(source, kind)
    with open(store, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return hit


def add_exception(store, url, cls, report, note=""):
    """A report that disagrees with a validation verdict is recorded against it, never written over it."""
    host, path = split(url)
    cls = str(cls or "").strip().lower()
    rows = load(store)
    verdict = None
    for r in reversed(rows):
        if (str(r.get("host") or "").lower() == host and str(r.get("path") or "/") == path
                and str(r.get("class") or "").lower() == cls and r.get("verdict") in ("positive", "negative")):
            verdict = r
            break
    row = {"schema": SCHEMA, "kind": "exception", "when": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "host": host, "path": path, "class": cls,
           "against": (verdict or {}).get("verdict_source") or {},
           "report": _source(report, "report"), "note": note}
    with open(store, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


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
    a1.add_argument("--technique", default="")
    a1.add_argument("--instrument", default="")
    a1.add_argument("--json", action="store_true")
    a2 = sub.add_parser("record")
    a2.add_argument("--store", required=True)
    a2.add_argument("--plan", required=True)
    a3 = sub.add_parser("verdict")
    a3.add_argument("--store", required=True)
    a3.add_argument("--url", required=True)
    a3.add_argument("--class", dest="cls", required=True)
    a3.add_argument("--verdict", required=True)
    a3.add_argument("--source", default="", help="path of the validation artifact the verdict came from")
    a3.add_argument("--source-kind", default="validation")
    a5 = sub.add_parser("exception")
    a5.add_argument("--store", required=True)
    a5.add_argument("--url", required=True)
    a5.add_argument("--class", dest="cls", required=True)
    a5.add_argument("--report", required=True)
    a5.add_argument("--note", default="")
    a4 = sub.add_parser("summary")
    a4.add_argument("--store", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "ask":
        ans = ask(load(a.store), a.url, a.cls, technique=a.technique, instrument=a.instrument)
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
        hit = set_verdict(a.store, a.url, a.cls, a.verdict, a.source, getattr(a, "source_kind", "validation"))
        if hit is None:
            print("no attempt on %s for class %s to put a verdict on" % (a.url, a.cls), file=sys.stderr)
            return 1
        print("verdict %s on %s%s for class %s" % (hit["verdict"], hit["host"], hit["path"], hit["class"]))
        return 0
    if a.cmd == "exception":
        row = add_exception(a.store, a.url, a.cls, a.report, a.note)
        print("exception recorded against %s on %s%s for class %s"
              % (row["against"].get("path") or "no verdict", row["host"], row["path"], row["class"]))
        return 0
    s = summary(load(a.store))
    print("%d attempt(s) over %d surface(s): %d positive, %d negative, %d unmeasured"
          % (s["rows"], s["surfaces"], s["positive"], s["negative"], s["unmeasured"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

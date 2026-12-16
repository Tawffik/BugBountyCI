#!/usr/bin/env python3
"""hunt_plan - the hunt stage's first action: the top row of the analysis queue, resolved to a class and a falsifier.

The chain this belongs to, and the reason it exists: the recon writes 92 files nobody reads, the analysis stage turns
them into an ordered queue with a citation per row, and this turns the top row into one planned request whose class
and falsifier are named before anything is sent. Every request the hunt makes traces back to a queue row, to a class
in the map, to a falsifier, and to the record the class came from. A request that cannot show all four is refused
here rather than discovered in a report six hours later.

    python3 scripts/hunt_plan.py --queue hunt-queue.jsonl --class-map method/class-map.json --out /tmp/plan
    python3 scripts/hunt_plan.py --queue hunt-queue.jsonl --class-map method/class-map.json --rank 3 --out /tmp/plan3

The interface it assumes from the class map - the corpus lane is producing this and it does not exist yet, so it is
written down here rather than guessed at twice:

  { "schema": "bounty-targets.class-map.v1",
    "classes": [ { "id": "...",                       # stable class id
                   "name": "...",                      # human name
                   "queue_class": "access control",    # how the analysis queue names this class
                   "request": { "method": "GET", "url_template": "{url}",
                                "headers": {...}, "body": null, "variants": [...] },
                   "falsifier": "...",                 # what observation proves the class absent
                   "evidence_required": [...],         # what must be captured to call it measured
                   "source": { "kind": "disclosed-report" | "estate-record",
                               "report": "...", "url": "...", "paid": true|false|null },
                   "instrument": "..." } ] }

Exit: 0 a plan was written, 1 refused (and the sentence says which of the four links is missing).
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attempt_memory  # noqa: E402  the hunt's own memory of what it already tried

REQUIRED = ("id", "queue_class", "request", "falsifier", "source")

# What each transport the estate has can actually do, measured rather than assumed: `_shared/UA-ATTRIBUTION.md`
# section 6 in the record proves the first three by reading back what httpbin saw. A programme that requires a
# User-Agent string is therefore unreachable until one of these says True, and the stage refuses rather than sending
# something that is not the request the programme allowed.
# Capability is data, not code. A transport is a row in this table with two separate facts: can it set a User-Agent
# at all, and is it available to the stage today. When a transport that can set one becomes available, the row flips
# to available in a JSON file and no code changes - which is the difference between a wall and a gate.
TRANSPORTS = {
    "web_fetch": {"can_set_user_agent": False, "available": True, "why": "takes no headers"},
    "page_context_fetch": {"can_set_user_agent": False, "available": True,
                           "why": "User-Agent is a forbidden header name, dropped before the request leaves the browser"},
    "cloud_browser": {"can_set_user_agent": False, "available": True,
                      "why": "the acquire surface takes a config label, a URL and a task description; there is no UA field"},
    # Being built by the bounty lane: a workflow_dispatch action that sends the request with curl from a GitHub runner,
    # which can set any header, and commits the response with its receipt. Capable today, not yet available.
    # Landed 2026-12-16 as .github/workflows/request.yml: dispatch-only, sets any header, commits headers.txt, body.bin,
    # the sha256 and status.json under evidence/requests/<label>/<utc-timestamp>/.
    "runner_curl": {"can_set_user_agent": True, "available": True,
                    "why": "request.yml on a GitHub runner; proved on doctolib row 1 at 2026-12-16T05:25:55Z"},
}


def ua_requirement(programme_path):
    """(string, citation) when the programme's own scope object requires a User-Agent string, else (None, None)."""
    if not programme_path or not os.path.isfile(programme_path):
        return None, None
    try:
        doc = json.load(open(programme_path, encoding="utf-8"))
    except ValueError:
        return None, None
    allowed = (doc.get("techniques") or {}).get("allowed") or doc.get("allowed") or []
    for entry in allowed:
        text = " ".join(str(entry.get(k) or "") for k in ("technique", "quote", "note"))
        if re.search(r"user.?agent", text, re.I):
            m = re.search(r'"([^"]{4,60})"\s*string to the user-agent', text, re.I) or \
                re.search(r'user.?agent[^.]{0,40}?"([^"]{4,60})"', text, re.I)
            token = m.group(1) if m else "(a string the scope names)"
            return token, "%s#allowed[%s]" % (programme_path, entry.get("id") or "?")
    return None, None


def load_queue(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def load_map(path):
    doc = json.load(open(path, encoding="utf-8"))
    return doc, {str(c.get("queue_class") or "").strip().lower(): c for c in doc.get("classes") or []}


def plan(row, cls, mapdoc):
    """The plan, or (None, refusal). Every refusal names the link that is missing."""
    for f in REQUIRED:
        if not cls.get(f):
            return None, "the class matched but carries no %r, so the request would have no %s to trace to" % (f, f)
    if not row.get("citation"):
        return None, "the queue row carries no citation, so the request would rest on nothing the recon wrote"
    req = cls["request"]
    if "{url}" not in str(req.get("url_template") or "") and not req.get("url_template"):
        return None, "the class request has no url_template, so there is no request to send"
    src = cls["source"]
    if not src.get("report") and not src.get("url"):
        return None, "the class names no source record, so the falsifier has no provenance"
    # A GraphQL operation is planned by its document, not by its path (2026-12-16). Substituting the asset into the
    # class's url_template sends `POST /graphql` with no query: it succeeds, it answers, and it measures nothing, once
    # per operation. So a row that carries an operation carries the request too, and a row whose operation lost its
    # document is refused here by name rather than sent as a bodyless POST.
    gop = row.get("graphql_operation") if isinstance(row.get("graphql_operation"), dict) else None
    if gop is not None:
        opname = gop.get("name") or "(unnamed)"
        if str(gop.get("kind") or "").lower() == "mutation":
            return None, ("operation %s is a mutation: it writes, and this plan measures reads - recorded, not sent"
                          % opname)
        if not str(gop.get("document") or "").strip():
            return None, ("operation %s carries no document, so the request would be a bodyless POST to the endpoint "
                          "that answers and measures nothing" % opname)
        return {
            "schema": "bounty-targets.hunt-plan.v1",
            "class_map_status": mapdoc.get("status"),
            "queue_row": {k: row.get(k) for k in ("rank", "asset", "what", "why", "class", "instrument", "citation",
                                                  "state")},
            "graphql_operation": {"name": gop.get("name"), "kind": gop.get("kind"),
                                  "required": gop.get("required") or []},
            "class": {"id": cls["id"], "name": cls.get("name"), "card_source": src.get("report"),
                      "source_kind": src.get("kind"), "paid": src.get("paid")},
            "request": {"method": "POST", "url": str(row.get("asset") or ""),
                        "headers": {"content-type": "application/json"},
                        "body": json.dumps({"query": gop["document"], "variables": {}}, sort_keys=True),
                        "variants": []},
            "falsifier": cls["falsifier"],
            "evidence_required": cls.get("evidence_required") or [],
            "trace": ["queue row %s (%s)" % (row.get("rank"), row.get("citation")),
                      "GraphQL operation %s, document carried from the inventory" % opname,
                      "class %s from %s" % (cls["id"], src.get("report") or src.get("url")),
                      "falsifier named before the first request"],
        }, None
    return {
        "schema": "bounty-targets.hunt-plan.v1",
        "class_map_status": mapdoc.get("status"),
        "queue_row": {k: row.get(k) for k in ("rank", "asset", "what", "why", "class", "instrument", "citation", "state")},
        "class": {"id": cls["id"], "name": cls.get("name"), "card_source": src.get("report"),
                  "source_kind": src.get("kind"), "paid": src.get("paid")},
        "request": {"method": req.get("method", "GET"),
                    "url": str(req.get("url_template") or "").replace("{url}", str(row.get("asset") or "")),
                    "headers": req.get("headers") or {}, "body": req.get("body"),
                    "variants": req.get("variants") or []},
        "falsifier": cls["falsifier"],
        "evidence_required": cls.get("evidence_required") or [],
        "trace": ["queue row %s (%s)" % (row.get("rank"), row.get("citation")),
                  "class %s from %s" % (cls["id"], src.get("report") or src.get("url")),
                  "falsifier named before the first request"],
    }, None


def md(p, mapdoc):
    q, c, r = p["queue_row"], p["class"], p["request"]
    out = ["# Hunt plan - %s" % q["asset"], "",
           "Class **%s** (%s). Falsifier stated before the request, because a request without one is a guess with "
           "packets." % (c["id"], c["name"]), "",
           "## The request", "", "```http", "%s %s" % (r["method"], r["url"]), "```", ""]
    if r["variants"]:
        out += ["Variants to send, one at a time, each with its own control:", ""] + ["- " + v for v in r["variants"]] + [""]
    out += ["## The falsifier", "", p["falsifier"], "",
            "## Evidence to capture before calling it measured", ""] + ["- " + e for e in p["evidence_required"]] + [""]
    out += ["## Why this row and not another", "",
            "- the analysis queue ranked it %s: %s" % (q["rank"], q["what"]),
            "- the queue's reason: %s" % q["why"],
            "- citation: `%s`" % q["citation"], "",
            "## The trace", ""] + ["- " + t for t in p["trace"]] + [""]
    if mapdoc.get("status", "").startswith("partial"):
        out += ["> The class map is **partial**: it holds %d class(es) written to fix this interface. A row whose class "
                "is not in the map is refused rather than hunted on instinct, which is the whole point of the map."
                % len(mapdoc.get("classes") or []), ""]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Turn the top analysis-queue row into one planned request.")
    ap.add_argument("--queue", required=True)
    ap.add_argument("--class-map", required=True)
    ap.add_argument("--rank", type=int, default=None, help="queue rank to plan; default the first actionable row")
    ap.add_argument("--programme", help="the programme's scope object (scope.json); its user-agent rule is enforced")
    ap.add_argument("--transports", help="JSON registry merged over the built-in transport table")
    ap.add_argument("--out", required=True)
    ap.add_argument("--memory", help="JSONL of prior attempts: the hunt asks it before it plans, and writes to it "
                                     "after. Without it the hunt cannot answer whether it has been here before, "
                                     "which is how a duplicate gets found twice.")
    a = ap.parse_args(argv)
    rows = load_queue(a.queue)
    mapdoc, by_class = load_map(a.class_map)
    if a.rank:
        cand = [r for r in rows if r.get("rank") == a.rank]
    else:
        cand = [r for r in rows if r.get("state") == "actionable"][:1]
    if not cand:
        print("hunt_plan: no row to plan - the queue has no actionable row at rank %s" % a.rank, file=sys.stderr)
        return 1
    row = cand[0]
    key = str(row.get("class") or "").strip().lower()
    cls = by_class.get(key)
    if not cls:
        print("hunt_plan: REFUSED - queue row %s aims at class %r and the class map has no entry for it. A request "
              "without a class has no falsifier, and a request without a falsifier is a guess with packets."
              % (row.get("rank"), row.get("class")), file=sys.stderr)
        return 1
    transports = dict(TRANSPORTS)
    if a.transports:
        try:
            transports.update(json.load(open(a.transports, encoding="utf-8")))
        except (OSError, ValueError) as exc:
            print("hunt_plan: REFUSED - the transport registry %s could not be read (%s), and a capability table that "
                  "cannot be read is not evidence that a transport exists" % (a.transports, exc), file=sys.stderr)
            return 1
    ua, ua_cite = ua_requirement(a.programme)
    if ua:
        capable = [n for n, t in transports.items() if t.get("can_set_user_agent") and t.get("available")]
        if not capable:
            print("hunt_plan: REFUSED - %s requires the User-Agent string %r (%s) and no transport this estate has can "
                  "set it: %s. Sending without the string is not the request the programme allowed, so this row stays "
                  "unsent rather than being sent non-compliantly (instrument gap: _shared/UA-ATTRIBUTION.md section 6)."
                  % (os.path.basename(os.path.dirname(a.programme)) or a.programme, ua, ua_cite,
                     "; ".join("%s: %s" % (n, t.get("why")) for n, t in transports.items()
                               if not (t.get("can_set_user_agent") and t.get("available")))),
                  file=sys.stderr)
            return 1
    p, refusal = plan(row, cls, mapdoc)
    if refusal:
        print("hunt_plan: REFUSED - " + refusal, file=sys.stderr)
        return 1
    # The one question the hunt asks before it sends anything: has this surface been tried, for this class, and
    # what happened. A surface that already reached a verdict is refused here, not discovered in a report later.
    if a.memory:
        ans = attempt_memory.ask(attempt_memory.load(a.memory), p["request"]["url"], p["class"]["id"],
                                 technique=attempt_memory.technique_of(p),
                                 instrument=attempt_memory.instrument_of(p))
        if ans["state"] == "asked-no-proof" and not ans.get("retryable"):
            print("hunt_plan: REFUSED - " + ans["reads"] + ".", file=sys.stderr)
            return 1
        if ans["state"] == "duplicate":
            print("hunt_plan: REFUSED - " + ans["reads"] + ". Sending it again adds a second record of one "
                  "surface, which is the duplicate this memory exists to stop.", file=sys.stderr)
            return 1
        print("memory: " + ans["reads"])
    p["artifact"] = a.out + ".json"
    if a.memory:
        attempt_memory.record(a.memory, p)
    json.dump(p, open(a.out + ".json", "w", encoding="utf-8"), indent=2)
    open(a.out + ".md", "w", encoding="utf-8").write(md(p, mapdoc))
    print("planned %s %s" % (p["request"]["method"], p["request"]["url"]))
    print("class %s, falsifier stated, %d evidence item(s) to capture" % (p["class"]["id"], len(p["evidence_required"])))
    print("wrote %s.json and %s.md" % (a.out, a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
